package endpoints

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// addServedRequest adds another local request with a delivered certificate
// for hostname and returns it.
func (f *agentFixture) addServedRequest(index int, hostname string) *unstructured.Unstructured {
	f.t.Helper()
	request := object(demandGVK, CellNamespace, fmt.Sprintf("ce-%040x", index))
	request.SetUID(types.UID(fmt.Sprintf("member-request-%d", index)))
	request.SetGeneration(1)
	request.SetCreationTimestamp(metav1.NewTime(f.now.Add(-time.Minute)))
	secret, digest := tlsFixture(f.t, hostname, f.now)
	secret.Name, secret.Namespace = DemandSecretName(request.GetName(), digest), CellNamespace
	secret.Annotations = map[string]string{certificateRevisionAnnotation: digest}
	if err := f.cell.Create(f.t.Context(), secret); err != nil {
		f.t.Fatal(err)
	}
	request.Object["spec"] = map[string]any{"location": f.config.Metro, "hostname": hostname, "revision": int64(1), "certificateRef": map[string]any{"name": secret.Name, "revision": digest}}
	if err := f.cell.Create(f.t.Context(), request); err != nil {
		f.t.Fatal(err)
	}
	return request
}

// acknowledgeEndpoint reports the provider applied the endpoint's current spec.
func (f *agentFixture) acknowledgeEndpoint(name string) {
	f.t.Helper()
	endpoint := object(registrationGVK, CellNamespace, name)
	f.get(endpoint)
	revision, _, _ := unstructured.NestedInt64(endpoint.Object, "spec", "revision")
	certificate, _, _ := unstructured.NestedString(endpoint.Object, "spec", "certificateRef", "revision")
	instance := map[string]any{"instanceName": "ei-pod-a", "observedRevision": revision, "appliedRevision": revision, "appliedCertificateRevision": certificate, "state": "Applied", "forwardingStopped": false, "lastHeartbeatTime": f.now.Format(time.RFC3339)}
	if err := unstructured.SetNestedSlice(endpoint.Object, []any{instance}, "status", "instances"); err != nil {
		f.t.Fatal(err)
	}
	if err := f.cell.Update(f.t.Context(), endpoint); err != nil {
		f.t.Fatal(err)
	}
}

// countingClient counts the API calls a round makes, by verb, kind and name.
func countingClient(t *testing.T, cell client.Client) (client.Client, func() map[string]int) {
	t.Helper()
	var mu sync.Mutex
	calls := map[string]int{}
	record := func(verb string, obj runtime.Object, name string) {
		gvk, err := apiutil.GVKForObject(obj, cell.Scheme())
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		calls[verb+" "+gvk.Kind+"/"+name]++
	}
	wrapped := interceptor.NewClient(cell.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, target client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			record("get", obj, key.Name)
			return target.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, target client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			record("list", list, "")
			return target.List(ctx, list, opts...)
		},
	})
	return wrapped, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}
}

func TestCellAgentRoundSharesListenerAndLeaseReads(t *testing.T) {
	f := newAgentFixture(t, false)
	f.deliver(1, "endpoint.connect.example.test")
	requests := []*unstructured.Unstructured{f.request}
	for index := 1; index <= 3; index++ {
		requests = append(requests, f.addServedRequest(index, fmt.Sprintf("endpoint-%d.connect.example.test", index)))
	}
	_ = f.round()
	for _, request := range requests {
		f.acknowledgeEndpoint(request.GetName())
	}
	cell := f.cell
	var calls func() map[string]int
	f.cell, calls = countingClient(t, cell)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.cell = cell
	for _, request := range requests {
		f.get(request)
		if phase := request.Object["status"].(map[string]any)["phase"]; phase != "Serving" {
			t.Fatalf("request %s: phase %v", request.GetName(), phase)
		}
	}
	counted := calls()
	shared := 0
	for call, count := range counted {
		kind := strings.SplitN(strings.Fields(call)[1], "/", 2)[0]
		switch kind {
		case "EdgeProvider", "EdgeService", "EdgeListener", "EdgeAttachment", "Lease", "EdgeInstanceList":
			shared++
			if count != 1 {
				t.Errorf("%s read %d times in one round, want once", call, count)
			}
		case "Secret", "MASQUEEndpoint":
			// Per request: certificates and endpoints are read live.
		}
	}
	if shared != 6 {
		t.Fatalf("round read %d shared objects, want 6: %v", shared, counted)
	}
	for _, request := range requests {
		if counted["get MASQUEEndpoint/"+request.GetName()] != 2 {
			t.Fatalf("endpoint %s not read live per request: %v", request.GetName(), counted)
		}
	}
}

func TestRoundReaderRereadsAfterReuseWindow(t *testing.T) {
	f := newAgentFixture(t, false)
	cell, calls := countingClient(t, f.cell)
	now := f.now
	reader := newRoundReader(cell, func() time.Time { return now })
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: CellNamespace, Name: "ei-pod-a"}}
	for range 2 {
		if err := reader.Get(t.Context(), client.ObjectKeyFromObject(lease), lease); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(roundReuse)
	if err := reader.Get(t.Context(), client.ObjectKeyFromObject(lease), lease); err != nil {
		t.Fatal(err)
	}
	if got := calls()["get Lease/ei-pod-a"]; got != 2 {
		t.Fatalf("lease read %d times, want 2", got)
	}
	secret := &corev1.Secret{}
	for range 2 {
		_ = reader.Get(t.Context(), client.ObjectKey{Namespace: CellNamespace, Name: "absent"}, secret)
	}
	if got := calls()["get Secret/absent"]; got != 2 {
		t.Fatalf("secret read %d times, want 2 live reads", got)
	}
}

func TestCellAgentRetiresWhenServingTimesOut(t *testing.T) {
	f := newAgentFixture(t, false)
	digest := f.deliver(1, "endpoint.connect.example.test")
	_ = f.round()
	f.acknowledge(1, digest, "Applied", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("Serving", "")
	f.point(3, "")
	f.addServedRequest(1, "endpoint-1.connect.example.test")

	// Serving work for the new request hangs; every call honours the
	// context like a real API client does.
	cell := f.cell
	f.cell = interceptor.NewClient(cell.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, target client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				<-ctx.Done()
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return target.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, target client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return target.List(ctx, list, opts...)
		},
		Update: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return target.Update(ctx, obj, opts...)
		},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	err := reconcileCell(ctx, f.cell, f.config, func() time.Time { return f.now })
	if err == nil || !strings.Contains(err.Error(), "serving budget exhausted") {
		t.Fatalf("want serving timeout reported, got %v", err)
	}
	f.cell = cell
	spec := f.endpoint().Object["spec"].(map[string]any)
	if spec["enabled"] != false || spec["revision"] != int64(3) {
		t.Fatalf("withdrawn endpoint not disabled when serving timed out: %v", spec)
	}
}
