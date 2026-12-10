package controller

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
)

// A Network read that fails must surface as an error, so the caller keeps
// every key. Only an absent or unusable Network reports NetworkNotReady,
// which revokes.
func TestDemandGatewayNetworkSeparatesFailedReads(t *testing.T) {
	gvk := schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"}
	network := func(prefix string) *unstructured.Unstructured {
		object := &unstructured.Unstructured{}
		object.SetGroupVersionKind(gvk)
		object.SetNamespace("default")
		object.SetName("net")
		if prefix != "" {
			_ = unstructured.SetNestedField(object.Object, prefix, "status", "ipam", "ipv6Prefix")
		}
		return object
	}
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract, NetworkRef: "net"}}
	for _, test := range []struct {
		name       string
		objects    []client.Object
		readErr    error
		wantErr    bool
		wantReason string
		wantPrefix string
	}{
		{name: "ready", objects: []client.Object{network("fd20:db8:4c::/48")}, wantPrefix: "fd20:db8:4c::/48"},
		{name: "absent", wantReason: "NetworkNotReady"},
		{name: "no prefix", objects: []client.Object{network("")}, wantReason: "NetworkNotReady"},
		{name: "invalid prefix", objects: []client.Object{network("10.0.0.0/8")}, wantReason: "NetworkNotReady"},
		{name: "timeout", objects: []client.Object{network("fd20:db8:4c::/48")}, readErr: context.DeadlineExceeded, wantErr: true},
		{name: "transport failure", objects: []client.Object{network("fd20:db8:4c::/48")}, readErr: errors.New("connection refused"), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(runtime.NewScheme()).WithObjects(test.objects...)
			if test.readErr != nil {
				builder = builder.WithInterceptorFuncs(interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
					return test.readErr
				}})
			}
			name, prefix, reason, _, err := demandGatewayNetwork(context.Background(), builder.Build(), gateway)
			if (err != nil) != test.wantErr || reason != test.wantReason || prefix != test.wantPrefix {
				t.Fatalf("name=%q prefix=%q reason=%q err=%v", name, prefix, reason, err)
			}
		})
	}
}
