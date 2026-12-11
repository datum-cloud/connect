package endpoints

import (
	"context"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// rolloutInstance adds a second provider instance "ei-pod-b" with a fresh
// lease, optionally being deleted, and returns it.
func rolloutInstance(t *testing.T, cell client.Client, now time.Time, deleting bool) *unstructured.Unstructured {
	t.Helper()
	ctx := context.Background()
	instance := galacticObject("EdgeInstance", "masque", "ei-pod-b")
	instance.SetUID("instance-b")
	instance.SetCreationTimestamp(metav1.NewTime(now.Add(-time.Minute)))
	instance.Object["spec"] = map[string]any{"providerRef": map[string]any{"name": "shared"}, "podUID": "pod-b", "nodeName": "node-b"}
	if deleting {
		instance.SetFinalizers([]string{"galactic.datumapis.com/edge-instance"})
	}
	if err := cell.Create(ctx, instance); err != nil {
		t.Fatal(err)
	}
	if deleting {
		if err := cell.Delete(ctx, instance); err != nil {
			t.Fatal(err)
		}
	}
	holder := "pod-b"
	duration := int32(30)
	renew := metav1.NewMicroTime(now)
	acquired := metav1.NewMicroTime(now.Add(-30 * time.Second))
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: "ei-pod-b", Namespace: "masque", UID: "lease-b", Labels: map[string]string{"galactic.datumapis.com/edge-provider": "shared"}, Annotations: map[string]string{"galactic.datumapis.com/edge-pod-uid": "pod-b", "galactic.datumapis.com/edge-renew-start": "1", "galactic.datumapis.com/edge-sequence": "1", "galactic.datumapis.com/edge-released": "false"}, OwnerReferences: []metav1.OwnerReference{{Kind: "EdgeInstance", UID: "instance-b"}}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseDurationSeconds: &duration, RenewTime: &renew, AcquireTime: &acquired}}
	if err := cell.Create(ctx, lease); err != nil {
		t.Fatal(err)
	}
	return instance
}

// addBackend appends a listener backend for an attachment of instance
// "ei-pod-b". With attach false the attachment does not exist.
func addBackend(t *testing.T, cell client.Client, endpoint *connect.ConnectEndpoint, now time.Time, attach bool, backend map[string]any) {
	t.Helper()
	ctx := context.Background()
	service := endpoint.Spec.Assignment.ListenerRef.ServiceRef
	attachment := galacticObject("EdgeAttachment", "masque", "ingress-pod-b")
	attachment.SetUID("attachment-b")
	attachment.SetGeneration(1)
	attachment.SetCreationTimestamp(metav1.NewTime(now.Add(-20 * time.Second)))
	attachment.Object["spec"] = map[string]any{"providerRef": map[string]any{"name": endpoint.Spec.Assignment.Provider}, "serviceRef": map[string]any{"namespace": service.Namespace, "name": service.Name, "uid": service.UID}, "instanceRef": map[string]any{"name": "ei-pod-b"}, "podUID": "pod-b"}
	attachment.Object["status"] = map[string]any{"nodeName": "node-b", "address": "fd00::11", "hostLink": "veth-b", "conditions": listenerConditions("Ready", "Programmed")}
	if attach {
		if err := cell.Create(ctx, attachment); err != nil {
			t.Fatal(err)
		}
	}
	entry := map[string]any{"attachment": "masque/ingress-pod-b", "uid": "attachment-b", "node": "node-b", "address": "fd00::11", "hostLink": "veth-b", "serving": false}
	for key, value := range backend {
		entry[key] = value
	}
	ref := endpoint.Spec.Assignment.ListenerRef
	listener := galacticObject("EdgeListener", ref.Namespace, ref.Name)
	if err := cell.Get(ctx, client.ObjectKeyFromObject(listener), listener); err != nil {
		t.Fatal(err)
	}
	backends, _, _ := unstructured.NestedSlice(listener.Object, "status", "backends")
	if err := unstructured.SetNestedSlice(listener.Object, append(backends, entry), "status", "backends"); err != nil {
		t.Fatal(err)
	}
	if err := cell.Update(ctx, listener); err != nil {
		t.Fatal(err)
	}
}

// setAck adds or replaces the acknowledgment of instance "ei-pod-b".
func setAck(t *testing.T, cell client.Client, registration *unstructured.Unstructured, ack map[string]any) {
	t.Helper()
	ctx := context.Background()
	if err := cell.Get(ctx, client.ObjectKeyFromObject(registration), registration); err != nil {
		t.Fatal(err)
	}
	entries, _, _ := unstructured.NestedSlice(registration.Object, "status", "instances")
	kept := []any{}
	for _, entry := range entries {
		if entry.(map[string]any)["instanceName"] != "ei-pod-b" {
			kept = append(kept, entry)
		}
	}
	if ack != nil {
		kept = append(kept, ack)
	}
	if err := unstructured.SetNestedSlice(registration.Object, kept, "status", "instances"); err != nil {
		t.Fatal(err)
	}
	if err := cell.Update(ctx, registration); err != nil {
		t.Fatal(err)
	}
}

func appliedAck(endpoint *connect.ConnectEndpoint, now time.Time) map[string]any {
	return map[string]any{"instanceName": "ei-pod-b", "observedRevision": endpoint.Status.Revision, "appliedRevision": endpoint.Status.Revision, "appliedCertificateRevision": endpoint.Status.CertificateRevision, "state": "Applied", "forwardingStopped": false, "lastHeartbeatTime": now.Format(time.RFC3339)}
}

// TestRolloutBackendsDoNotBlockEnabling covers a provider rollout: Galactic
// still lists the old or not yet allocated attachment as a non-serving
// backend, and enabling checks and capacity observation must ignore it.
func TestRolloutBackendsDoNotBlockEnabling(t *testing.T) {
	for _, tc := range []struct {
		name     string
		instance bool
		attach   bool
		backend  map[string]any
	}{
		{name: "draining", instance: true, attach: true},
		{name: "unallocated", instance: true, attach: true, backend: map[string]any{"node": "", "address": "", "hostLink": ""}},
		{name: "attachment-gone", instance: true},
		{name: "instance-gone", attach: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			cell, registration := membershipFixture(t, endpoint, now)
			if tc.instance {
				rolloutInstance(t, cell, now, false)
				setAck(t, cell, registration, appliedAck(endpoint, now))
			}
			addBackend(t, cell, endpoint, now, tc.attach, tc.backend)
			driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
			if err := driver.Applied(ctx, endpoint, true); err != nil {
				t.Fatalf("one draining and one serving backend: %v", err)
			}
			if _, err := ObserveCellCapacity(ctx, cell, "masque", endpoint.Spec.Assignment, func() time.Time { return now }); err != nil {
				t.Fatalf("capacity: %v", err)
			}
			// The same backend reported as serving must still be fully proven.
			if tc.name != "draining" {
				ref := endpoint.Spec.Assignment.ListenerRef
				listener := galacticObject("EdgeListener", ref.Namespace, ref.Name)
				if err := cell.Get(ctx, client.ObjectKeyFromObject(listener), listener); err != nil {
					t.Fatal(err)
				}
				backends, _, _ := unstructured.NestedSlice(listener.Object, "status", "backends")
				backends[1].(map[string]any)["serving"] = true
				_ = unstructured.SetNestedSlice(listener.Object, backends, "status", "backends")
				if err := cell.Update(ctx, listener); err != nil {
					t.Fatal(err)
				}
				if driver.Applied(ctx, endpoint, true) == nil {
					t.Fatal("unproven serving backend accepted")
				}
			}
		})
	}
}

// TestDeletingInstanceDuringRollout checks that an instance being deleted no
// longer blocks enabling, while a live instance without the current
// certificate still does.
func TestDeletingInstanceDuringRollout(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	endpoint := endpointFixture()
	endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
	cell, _ := membershipFixture(t, endpoint, now)
	rolloutInstance(t, cell, now, true)
	addBackend(t, cell, endpoint, now, true, nil)
	driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
	if err := driver.Applied(ctx, endpoint, true); err != nil {
		t.Fatalf("deleting instance blocked enabling: %v", err)
	}
	if _, err := ObserveCellCapacity(ctx, cell, "masque", endpoint.Spec.Assignment, func() time.Time { return now }); err != nil {
		t.Fatalf("deleting instance blocked capacity: %v", err)
	}

	// A live instance that has not applied the certificate still blocks it.
	live, registration := membershipFixture(t, endpoint, now)
	rolloutInstance(t, live, now, false)
	addBackend(t, live, endpoint, now, true, nil)
	stale := appliedAck(endpoint, now)
	stale["appliedCertificateRevision"] = "old"
	setAck(t, live, registration, stale)
	driver.Cells["cell-a"] = live
	if driver.Applied(ctx, endpoint, true) == nil {
		t.Fatal("live instance without the current certificate accepted")
	}
}

// TestDisableRequiresDrainingInstance checks that a disable still waits for
// every instance, including one whose backend is draining or which is being
// deleted, to stop forwarding.
func TestDisableRequiresDrainingInstance(t *testing.T) {
	for _, deleting := range []bool{false, true} {
		t.Run(map[bool]string{false: "draining", true: "deleting"}[deleting], func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			cell, registration := membershipFixture(t, endpoint, now)
			rolloutInstance(t, cell, now, deleting)
			addBackend(t, cell, endpoint, now, true, nil)
			_ = unstructured.SetNestedField(registration.Object, false, "spec", "enabled")
			entries, _, _ := unstructured.NestedSlice(registration.Object, "status", "instances")
			entries[0].(map[string]any)["state"] = "Disabled"
			entries[0].(map[string]any)["forwardingStopped"] = true
			_ = unstructured.SetNestedSlice(registration.Object, entries, "status", "instances")
			if err := cell.Update(ctx, registration); err != nil {
				t.Fatal(err)
			}
			driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
			for _, stopped := range []bool{false, true} {
				ack := appliedAck(endpoint, now)
				ack["state"], ack["forwardingStopped"] = "Disabled", stopped
				if !stopped {
					ack["state"] = "Applied"
				}
				setAck(t, cell, registration, ack)
				err := driver.Applied(ctx, endpoint, false)
				if stopped && err != nil {
					t.Fatal(err)
				}
				if !stopped && err == nil {
					t.Fatal("instance still forwarding accepted as stopped")
				}
			}
		})
	}
}

// TestProviderClockSkew accepts provider timestamps slightly ahead of the
// local clock and rejects ones beyond the bound.
func TestProviderClockSkew(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ahead time.Duration
		lease bool
		valid bool
	}{
		{"heartbeat-slightly-ahead", time.Second, false, true},
		{"heartbeat-far-ahead", 5 * time.Second, false, false},
		{"lease-slightly-ahead", time.Second, true, true},
		{"lease-far-ahead", 5 * time.Second, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			cell, registration := membershipFixture(t, endpoint, now)
			if tc.lease {
				lease := &coordinationv1.Lease{}
				if err := cell.Get(ctx, types.NamespacedName{Namespace: "masque", Name: "ei-pod-a"}, lease); err != nil {
					t.Fatal(err)
				}
				lease.Spec.RenewTime = &metav1.MicroTime{Time: now.Add(tc.ahead)}
				if err := cell.Update(ctx, lease); err != nil {
					t.Fatal(err)
				}
			} else {
				entries, _, _ := unstructured.NestedSlice(registration.Object, "status", "instances")
				entries[0].(map[string]any)["lastHeartbeatTime"] = now.Add(tc.ahead).Format(time.RFC3339)
				_ = unstructured.SetNestedSlice(registration.Object, entries, "status", "instances")
				if err := cell.Update(ctx, registration); err != nil {
					t.Fatal(err)
				}
			}
			driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
			err := driver.Applied(ctx, endpoint, true)
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid && err == nil {
				t.Fatal("timestamp beyond the skew bound accepted")
			}
		})
	}
}
