package endpoints

import (
	"context"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func cachedFixture(t *testing.T) (*KubernetesDriver, client.Client, *connect.ConnectEndpoint) {
	t.Helper()
	live := resourceClient(t)
	empty := resourceClient(t) // a cache that has seen nothing yet
	endpoint := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "ce-one", UID: "endpoint-uid"}}
	return &KubernetesDriver{Project: live, ProjectReader: empty}, live, endpoint
}

// A cache that has not seen a record created a moment ago must not make the
// withdrawal look finished: the records are read live and deleted.
func TestWithdrawalReadsLiveNotACacheMiss(t *testing.T) {
	ctx := context.Background()
	driver, live, endpoint := cachedFixture(t)
	for _, suffix := range []string{"route-a", "route-aaaa"} {
		record := object(recordGVK, "service", endpoint.Name+"-"+suffix)
		record.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
		if err := live.Create(ctx, record); err != nil {
			t.Fatal(err)
		}
	}
	// The cache lags, but the first withdrawal pass already deletes through
	// the live read.
	_ = driver.publishRoutes(ctx, endpoint, false)
	for _, suffix := range []string{"route-a", "route-aaaa"} {
		err := live.Get(ctx, client.ObjectKey{Namespace: "service", Name: endpoint.Name + "-" + suffix}, object(recordGVK, "service", endpoint.Name+"-"+suffix))
		if !apierrors.IsNotFound(err) {
			t.Fatalf("%s record survived a withdrawal that read a cache miss: %v", suffix, err)
		}
	}
	if err := driver.publishRoutes(ctx, endpoint, false); err != nil {
		t.Fatalf("withdrawal not finished once the records are gone: %v", err)
	}
}

// The cleanup check for remaining route records is live too.
func TestRemovalChecksReadLive(t *testing.T) {
	ctx := context.Background()
	driver, live, endpoint := cachedFixture(t)
	record := object(recordGVK, "service", endpoint.Name+"-challenge")
	record.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
	if err := live.Create(ctx, record); err != nil {
		t.Fatal(err)
	}
	if done, err := driver.RemoveCertificate(ctx, endpoint); err != nil || done {
		t.Fatalf("removal finished (%v, %v) with the challenge record still there", done, err)
	}
	if err := live.Get(ctx, client.ObjectKeyFromObject(record), object(recordGVK, "service", record.GetName())); !apierrors.IsNotFound(err) {
		t.Fatalf("challenge record survived removal: %v", err)
	}
}

// A cache that misses a record the API already has makes the create fail with
// AlreadyExists; the record is then read live and converged, not reported as a
// failure.
func TestEnsureRetriesALiveReadAfterACacheMiss(t *testing.T) {
	ctx := context.Background()
	driver, live, endpoint := cachedFixture(t)
	existing := object(recordGVK, "service", endpoint.Name+"-route-a")
	existing.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
	existing.Object["spec"] = map[string]interface{}{"recordType": "A"}
	if err := live.Create(ctx, existing); err != nil {
		t.Fatal(err)
	}
	desired := object(recordGVK, "service", endpoint.Name+"-route-a")
	desired.Object["spec"] = map[string]interface{}{"recordType": "A", "records": []interface{}{"x"}}
	if err := ensureRead(ctx, driver.projectReader(), driver.Project, endpoint, desired); err != nil {
		t.Fatalf("ensure after a cache miss: %v", err)
	}
	stored := object(recordGVK, "service", existing.GetName())
	if err := live.Get(ctx, client.ObjectKeyFromObject(stored), stored); err != nil {
		t.Fatal(err)
	}
	if records, _, _ := unstructured.NestedSlice(stored.Object, "spec", "records"); len(records) != 1 {
		t.Fatalf("record not converged after the retry: %v", stored.Object["spec"])
	}
}

// Cleanup does not take a cache miss for "no route record remains": it reads
// the records live before it goes on to the hub and the certificate.
func TestDrainReadsRouteRecordsLive(t *testing.T) {
	ctx := context.Background()
	live := resourceClient(t)
	endpoint := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "ce-one", UID: "endpoint-uid"}, Spec: connect.ConnectEndpointSpec{Lifecycle: "Deleting"}}
	if err := live.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	record := object(recordGVK, "service", endpoint.Name+"-route-a")
	record.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
	if err := live.Create(ctx, record); err != nil {
		t.Fatal(err)
	}
	svc := &Service{
		Demand:     &KubernetesDriver{Project: live, ProjectReader: resourceClient(t), Karmada: resourceClient(t), RuntimeNamespace: "runtime", Now: time.Now},
		Reconciler: &Reconciler{Project: live, Now: time.Now},
		Customer:   func(context.Context, string) (client.Client, error) { return resourceClient(t), nil },
	}
	drained, err := svc.drainDemand(ctx, endpoint)
	if drained {
		t.Fatalf("drained (%v) while a route record still exists", err)
	}
}

// The certificate request is read live when it is removed: a cache that has
// not seen it must not end the removal with the request still there.
func TestCertificateRemovalReadsLive(t *testing.T) {
	ctx := context.Background()
	driver, live, endpoint := cachedFixture(t)
	endpoint.Status.CertificateRef.Name = endpoint.Name
	certificate := object(certificateGVK, "service", endpoint.Name)
	certificate.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
	if err := live.Create(ctx, certificate); err != nil {
		t.Fatal(err)
	}
	if done, err := driver.RemoveCertificate(ctx, endpoint); err != nil || done {
		t.Fatalf("removal finished (%v, %v) with the certificate request still there", done, err)
	}
	if err := live.Get(ctx, client.ObjectKeyFromObject(certificate), object(certificateGVK, "service", certificate.GetName())); !apierrors.IsNotFound(err) {
		t.Fatalf("certificate request survived removal: %v", err)
	}
}
