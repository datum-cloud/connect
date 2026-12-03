package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestStagingDNSLifecycle(t *testing.T) {
	ctx := t.Context()
	settings := ConsumerPlacement{Enabled: true, Project: "connect-managed-e2e-staging", SourceNamespace: "default", Gateway: "edge-unattended-canary", Location: "us-central-1", Member: "us-central-1-staging-lab", Domain: stagingDomain, StagingDNS: "active"}
	source := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: placementName(settings.Gateway, settings.Location), UID: stagingUID}}
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(source).Build()
	zone := stagingObject(stagingDNSGroup.WithKind("DNSZone"), stagingDomain, map[string]any{"domainName": stagingDomain, "dnsZoneClassName": "datum-external-global-dns"})
	writerUID := "ae9d44e0-2710-4f42-a48d-1963d27822c7"
	var deleted []string
	settings.StagingWriter = fake.NewClientBuilder().WithObjects(zone).WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if obj.GetObjectKind().GroupVersionKind().Kind == "SelfSubjectReview" {
			return unstructured.SetNestedMap(obj.(*unstructured.Unstructured).Object, map[string]any{"username": "connect-endpoint-controller@connect-managed-svc-staging.identity.miloapis.com", "uid": writerUID}, "status", "userInfo")
		}
		obj.SetUID(types.UID(obj.GetName()))
		obj.SetGeneration(1)
		return c.Create(ctx, obj, opts...)
	}, Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		fence := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
		if fence == nil || *fence.UID != obj.GetUID() || *fence.ResourceVersion != obj.GetResourceVersion() {
			t.Fatal("unfenced delete")
		}
		deleted = append(deleted, obj.GetName())
		return c.Delete(ctx, obj, opts...)
	}}).Build()
	read := func(kind schema.GroupVersionKind, name string, exists bool) *unstructured.Unstructured {
		t.Helper()
		obj := stagingObject(kind, name, nil)
		err := settings.StagingWriter.Get(ctx, client.ObjectKeyFromObject(obj), obj)
		if exists && err != nil || !exists && !apierrors.IsNotFound(err) {
			t.Fatalf("%s expected exists=%t: %v", name, exists, err)
		}
		return obj
	}
	certKind := schema.GroupVersionKind{Group: "certificates.miloapis.com", Version: "v1alpha1", Kind: "TLSCertificate"}
	recordKind := stagingDNSGroup.WithKind("DNSRecordSet")
	sync := func(wantError bool) {
		t.Helper()
		_, _, err := settings.stagingLifecycle(ctx, project, settings.Project, source, true)
		if (err != nil) != wantError {
			t.Fatalf("error=%v", err)
		}
	}
	original := source.UID
	source.UID = "replacement"
	sync(false)
	read(certKind, stagingName, false)
	source.UID = original
	sync(false)
	read(certKind, stagingName, false)
	writerUID = "wrong"
	sync(true)
	read(certKind, stagingName, false)
	writerUID = "ae9d44e0-2710-4f42-a48d-1963d27822c7"
	sync(false)
	cert := read(certKind, stagingName, true)
	read(recordKind, stagingName+"-route", false)
	target := strings.Repeat("a", 32) + ".acme-validation.datum-staging.net"
	required := map[string]any{"type": "CNAME", "purpose": "Certificate", "name": "_acme-challenge." + stagingHost, "content": "outside.invalid"}
	revision := strings.Repeat("a", 64)
	cert.Object["status"] = map[string]any{"requiredDNSRecords": []any{required}, "conditions": []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}}, "certificateRevision": revision}
	save := func(obj *unstructured.Unstructured) {
		t.Helper()
		if err := settings.StagingWriter.Update(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	save(cert)
	sync(true)
	read(recordKind, stagingName+"-challenge", false)
	required["content"] = target
	save(cert)
	loaded := false
	settings.verifyFrontend = func(_ context.Context, observed string) error {
		if observed != revision {
			t.Fatal("wrong revision")
		}
		if !loaded {
			return errors.New("listener unavailable")
		}
		return nil
	}
	sync(true)
	read(recordKind, stagingName+"-challenge", true)
	read(recordKind, stagingName+"-route", false)
	loaded = true
	sync(false)
	route := read(recordKind, stagingName+"-route", true)
	if !reflectSpecs(route, stagingRecord("-route", stagingName, stagingFrontend)) {
		t.Fatal(route)
	}
	settings.StagingDNS = "issue"
	sync(false)
	read(recordKind, stagingName+"-route", false)
	settings.StagingDNS = "active"
	sync(false)
	settings.StagingDNS = "drain"
	route = read(recordKind, stagingName+"-route", true)
	route.SetLabels(nil)
	save(route)
	sync(true)
	read(certKind, stagingName, true)
	read(recordKind, stagingName+"-challenge", true)
	route.SetLabels(map[string]string{projectionUID: stagingUID})
	save(route)
	deleted = nil
	for range 4 {
		sync(false)
	}
	if strings.Join(deleted, ",") != stagingName+"-route,"+stagingName+"-challenge,"+stagingName || len(source.Finalizers) != 0 {
		t.Fatalf("deletions=%v finalizers=%v", deleted, source.Finalizers)
	}
}

func reflectSpecs(left, right *unstructured.Unstructured) bool {
	return reflect.DeepEqual(left.Object["spec"], right.Object["spec"])
}
