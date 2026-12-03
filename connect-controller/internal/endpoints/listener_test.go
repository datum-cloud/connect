package endpoints

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func listenerFixture(endpoint *connect.ConnectEndpoint, instance *unstructured.Unstructured, now time.Time) []client.Object {
	assignment := endpoint.Spec.Assignment
	ref := assignment.ListenerRef
	provider := galacticObject("EdgeProvider", "", assignment.Provider)
	provider.SetUID(types.UID(assignment.ProviderUID))
	provider.Object["spec"] = map[string]any{"capabilities": []any{map[string]any{"name": "SocketAccess", "version": "v1"}, map[string]any{"name": "PublicListener", "version": "v1"}}}
	provider.Object["status"] = map[string]any{"approved": true}
	service := galacticObject("EdgeService", ref.ServiceRef.Namespace, ref.ServiceRef.Name)
	service.SetUID(types.UID(ref.ServiceRef.UID))
	service.SetGeneration(1)
	service.Object["spec"] = map[string]any{"providerRef": map[string]any{"name": assignment.Provider}, "capabilities": []any{"SocketAccess", "PublicListener"}}
	service.Object["status"] = map[string]any{"observedGeneration": int64(1), "conditions": listenerConditions("Admitted", "TrafficPolicyResolved")}
	attachment := galacticObject("EdgeAttachment", instance.GetNamespace(), "ingress-pod-a")
	attachment.SetUID("attachment-a")
	attachment.SetGeneration(1)
	attachment.SetCreationTimestamp(metav1.NewTime(now.Add(-20 * time.Second)))
	pod, _, _ := unstructured.NestedString(instance.Object, "spec", "podUID")
	node, _, _ := unstructured.NestedString(instance.Object, "spec", "nodeName")
	attachment.Object["spec"] = map[string]any{"providerRef": map[string]any{"name": assignment.Provider}, "serviceRef": map[string]any{"namespace": ref.ServiceRef.Namespace, "name": ref.ServiceRef.Name, "uid": ref.ServiceRef.UID}, "instanceRef": map[string]any{"name": instance.GetName()}, "podUID": pod}
	attachment.Object["status"] = map[string]any{"nodeName": node, "address": "fd00::10", "hostLink": "veth-a", "conditions": listenerConditions("Ready", "Programmed")}
	listener := galacticObject("EdgeListener", ref.Namespace, ref.Name)
	listener.SetUID(types.UID(ref.UID))
	listener.SetGeneration(1)
	addresses, _ := PublicAddresses(assignment.Addresses)
	listener.Object["spec"] = map[string]any{"providerRef": map[string]any{"name": assignment.Provider}, "serviceRef": map[string]any{"namespace": ref.ServiceRef.Namespace, "name": ref.ServiceRef.Name}, "ports": []any{map[string]any{"protocol": "tcp", "port": int64(443), "backendPort": int64(ref.TCPBackendPort)}, map[string]any{"protocol": "udp", "port": int64(443), "backendPort": int64(ref.UDPBackendPort)}}}
	_ = unstructured.SetNestedStringSlice(listener.Object, addresses, "spec", "addresses")
	listener.Object["status"] = map[string]any{"observedGeneration": int64(1), "conditions": listenerConditions("Accepted", "Programmed"), "backends": []any{map[string]any{"attachment": attachment.GetNamespace() + "/" + attachment.GetName(), "uid": string(attachment.GetUID()), "node": node, "address": "fd00::10", "hostLink": "veth-a", "serving": true}}}
	return []client.Object{provider, service, attachment, listener}
}

func listenerConditions(names ...string) []any {
	conditions := []any{}
	for _, name := range names {
		conditions = append(conditions, map[string]any{"type": name, "status": "True", "observedGeneration": int64(1)})
	}
	return conditions
}

func TestListenerIndependentNamespaceAndCurrentService(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-backend-namespace", "service-generation", "service-observed-generation", "service-admission", "service-policy", "service-condition-generation", "service-capability", "provider-capability", "provider-capability-version"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Spec.Assignment.ListenerRef.Namespace = "galactic-system"
			endpoint.Spec.Assignment.ListenerRef.ServiceRef.Namespace = "galactic-system"
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			cell, _ := membershipFixtureInNamespace(t, endpoint, now, "masque-system")
			driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque-system", Now: func() time.Time { return now }}
			ref := endpoint.Spec.Assignment.ListenerRef
			listener := galacticObject("EdgeListener", ref.Namespace, ref.Name)
			service := galacticObject("EdgeService", ref.ServiceRef.Namespace, ref.ServiceRef.Name)
			provider := galacticObject("EdgeProvider", "", endpoint.Spec.Assignment.Provider)
			for _, resource := range []*unstructured.Unstructured{listener, service, provider} {
				if err := cell.Get(ctx, client.ObjectKeyFromObject(resource), resource); err != nil {
					t.Fatal(err)
				}
			}
			set := func(resource *unstructured.Unstructured, value any, path ...string) {
				t.Helper()
				if err := unstructured.SetNestedField(resource.Object, value, path...); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "wrong-backend-namespace":
				backends, _, _ := unstructured.NestedSlice(listener.Object, "status", "backends")
				backends[0].(map[string]any)["attachment"] = "galactic-system/ingress-pod-a"
				set(listener, backends, "status", "backends")
				if err := cell.Update(ctx, listener); err != nil {
					t.Fatal(err)
				}
			case "service-generation":
				service.SetGeneration(2)
			case "service-observed-generation":
				set(service, int64(0), "status", "observedGeneration")
			case "service-admission", "service-policy", "service-condition-generation":
				conditions := listenerConditions("Admitted", "TrafficPolicyResolved")
				index := 0
				if scenario == "service-policy" {
					index = 1
				}
				if scenario == "service-condition-generation" {
					conditions[index].(map[string]any)["observedGeneration"] = int64(0)
				} else {
					conditions[index].(map[string]any)["status"] = "False"
				}
				set(service, conditions, "status", "conditions")
			case "service-capability":
				set(service, []any{"SocketAccess"}, "spec", "capabilities")
			case "provider-capability", "provider-capability-version":
				capabilities := []any{map[string]any{"name": "SocketAccess", "version": "v1"}}
				if scenario == "provider-capability-version" {
					capabilities = append(capabilities, map[string]any{"name": "PublicListener", "version": "v2"})
				}
				set(provider, capabilities, "spec", "capabilities")
			}
			for _, resource := range []*unstructured.Unstructured{service, provider} {
				if err := cell.Update(ctx, resource); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := driver.ObserveListener(ctx, endpoint); (err == nil) != (scenario == "valid" || scenario == "wrong-backend-namespace") {
				t.Fatalf("listener observation = %v", err)
			}
			if err := driver.Applied(ctx, endpoint, true); (err == nil) != (scenario == "valid") {
				t.Fatalf("applied = %v", err)
			}
		})
	}
}

func TestListenerAndBackendIdentityFencing(t *testing.T) {
	for _, scenario := range []string{"valid", "provider-replaced", "provider-unapproved", "service-replaced", "listener-replaced", "stale-generation", "stale-condition", "wrong-vip", "missing-family", "wrong-port", "wrong-backend-port", "wrong-provider", "wrong-service", "wrong-backend-uid", "wrong-backend-node", "wrong-backend-address", "wrong-pod", "wrong-instance", "wrong-service-uid", "attachment-not-ready", "attachment-stale-condition", "replacement-old-ack", "replacement-fresh-ack", "draining", "draining-stale-ack", "nonserving-stale-ack", "no-serving", "missing-listener"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			cell, registration := membershipFixture(t, endpoint, now)
			driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
			listener := galacticObject("EdgeListener", "masque", "public")
			attachment := galacticObject("EdgeAttachment", "masque", "ingress-pod-a")
			for _, resource := range []*unstructured.Unstructured{listener, attachment} {
				if err := cell.Get(ctx, client.ObjectKeyFromObject(resource), resource); err != nil {
					t.Fatal(err)
				}
			}
			change := func(resource *unstructured.Unstructured, value any, fields ...string) {
				t.Helper()
				if err := unstructured.SetNestedField(resource.Object, value, fields...); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "provider-replaced":
				endpoint.Spec.Assignment.ProviderUID = "other"
			case "provider-unapproved":
				provider := galacticObject("EdgeProvider", "", "shared")
				if err := cell.Get(ctx, client.ObjectKeyFromObject(provider), provider); err != nil {
					t.Fatal(err)
				}
				change(provider, false, "status", "approved")
				if err := cell.Update(ctx, provider); err != nil {
					t.Fatal(err)
				}
			case "service-replaced":
				endpoint.Spec.Assignment.ListenerRef.ServiceRef.UID = "other"
			case "listener-replaced":
				endpoint.Spec.Assignment.ListenerRef.UID = "other"
			case "stale-generation":
				listener.SetGeneration(2)
			case "stale-condition":
				change(listener, int64(2), "status", "observedGeneration")
				listener.SetGeneration(2)
			case "wrong-vip":
				change(listener, []any{"192.0.2.11", "2001:db8::10"}, "spec", "addresses")
			case "missing-family":
				change(listener, []any{"192.0.2.10"}, "spec", "addresses")
			case "wrong-port", "wrong-backend-port":
				ports, _, _ := unstructured.NestedSlice(listener.Object, "spec", "ports")
				field := "port"
				if scenario == "wrong-backend-port" {
					field = "backendPort"
				}
				ports[0].(map[string]any)[field] = int64(9443)
				change(listener, ports, "spec", "ports")
			case "wrong-provider":
				change(listener, "other", "spec", "providerRef", "name")
			case "wrong-service":
				change(listener, "other", "spec", "serviceRef", "namespace")
			case "wrong-backend-uid", "wrong-backend-node", "wrong-backend-address", "no-serving", "nonserving-stale-ack":
				backends, _, _ := unstructured.NestedSlice(listener.Object, "status", "backends")
				backend := backends[0].(map[string]any)
				switch scenario {
				case "wrong-backend-uid":
					backend["uid"] = "other"
				case "wrong-backend-node":
					backend["node"] = "other"
				case "wrong-backend-address":
					backend["address"] = "fd00::11"
				default:
					backend["serving"] = false
				}
				change(listener, backends, "status", "backends")
			case "wrong-pod":
				change(attachment, "other", "spec", "podUID")
			case "wrong-instance":
				change(attachment, "ei-other", "spec", "instanceRef", "name")
			case "wrong-service-uid":
				change(attachment, "other", "spec", "serviceRef", "uid")
			case "attachment-not-ready":
				change(attachment, listenerConditions("Programmed"), "status", "conditions")
			case "attachment-stale-condition":
				attachment.SetGeneration(2)
			case "replacement-old-ack", "replacement-fresh-ack":
				if err := cell.Delete(ctx, attachment); err != nil {
					t.Fatal(err)
				}
				attachment.SetUID("replacement-attachment")
				attachment.SetResourceVersion("")
				attachment.SetCreationTimestamp(metav1.NewTime(now))
				if scenario == "replacement-fresh-ack" {
					attachment.SetCreationTimestamp(metav1.NewTime(now.Add(-time.Second)))
				}
				if err := cell.Create(ctx, attachment); err != nil {
					t.Fatal(err)
				}
				backends, _, _ := unstructured.NestedSlice(listener.Object, "status", "backends")
				backends[0].(map[string]any)["uid"] = string(attachment.GetUID())
				change(listener, backends, "status", "backends")
			case "draining", "draining-stale-ack":
				change(attachment, listenerConditions("Ready", "Programmed", "Draining"), "status", "conditions")
				change(attachment, now.Add(time.Minute).Format(time.RFC3339), "status", "drainDeadline")
			}
			if scenario == "draining-stale-ack" || scenario == "nonserving-stale-ack" {
				entries, _, _ := unstructured.NestedSlice(registration.Object, "status", "instances")
				entries[0].(map[string]any)["appliedCertificateRevision"] = "old"
				change(registration, entries, "status", "instances")
				if err := cell.Update(ctx, registration); err != nil {
					t.Fatal(err)
				}
			}
			for _, resource := range []*unstructured.Unstructured{listener, attachment} {
				if err := cell.Update(ctx, resource); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "missing-listener" {
				if err := cell.Delete(ctx, listener); err != nil {
					t.Fatal(err)
				}
			}
			err := driver.Applied(ctx, endpoint, true)
			valid := scenario == "valid" || scenario == "replacement-fresh-ack" || scenario == "draining"
			if valid && err != nil {
				t.Fatal(err)
			}
			if !valid && err == nil {
				t.Fatal("unsafe listener evidence accepted")
			}
		})
	}
}

func TestAssignmentRequiresExplicitCanonicalFamilies(t *testing.T) {
	for _, addresses := range []connect.EndpointAddresses{{}, {IPv4: "2001:db8::10"}, {IPv6: "192.0.2.10"}, {IPv6: "::ffff:192.0.2.10"}, {IPv6: "2001:0db8::10"}, {IPv6: "fe80::1%en0"}, {IPv4: "0.0.0.0"}} {
		assignment := endpointFixture().Spec.Assignment
		assignment.Addresses = addresses
		if ValidateAssignment(assignment) == nil {
			t.Fatalf("invalid families accepted: %+v", addresses)
		}
	}
	if ValidateAssignment(connect.EndpointAssignment{Cell: "cell", Provider: "provider", Frontend: "frontend.example.test"}) == nil {
		t.Fatal("legacy managed assignment accepted")
	}
}

func TestLeaseRecordFencesListenerReadiness(t *testing.T) {
	for _, scenario := range []string{"wrong-provider", "missing-sequence", "negative-sequence", "missing-renew-start", "negative-renew-start", "missing-released", "released", "expired", "zero-duration", "renew-before-acquire", "missing-holder", "owner-replaced"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			cell, _ := membershipFixture(t, endpoint, now)
			lease := &coordinationv1.Lease{}
			if err := cell.Get(ctx, client.ObjectKey{Namespace: "masque", Name: "ei-pod-a"}, lease); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "wrong-provider":
				lease.Labels["galactic.datumapis.com/edge-provider"] = "other"
			case "missing-sequence":
				delete(lease.Annotations, "galactic.datumapis.com/edge-sequence")
			case "negative-sequence":
				lease.Annotations["galactic.datumapis.com/edge-sequence"] = "-1"
			case "missing-renew-start":
				delete(lease.Annotations, "galactic.datumapis.com/edge-renew-start")
			case "negative-renew-start":
				lease.Annotations["galactic.datumapis.com/edge-renew-start"] = "-1"
			case "missing-released":
				delete(lease.Annotations, "galactic.datumapis.com/edge-released")
			case "released":
				lease.Annotations["galactic.datumapis.com/edge-released"] = "true"
			case "expired":
				lease.Spec.RenewTime = &metav1.MicroTime{Time: now.Add(-31 * time.Second)}
			case "zero-duration":
				*lease.Spec.LeaseDurationSeconds = 0
			case "renew-before-acquire":
				lease.Spec.RenewTime = &metav1.MicroTime{Time: lease.Spec.AcquireTime.Add(-time.Second)}
			case "missing-holder":
				lease.Spec.HolderIdentity = nil
			case "owner-replaced":
				lease.OwnerReferences[0].UID = "other"
			}
			if err := cell.Update(ctx, lease); err != nil {
				t.Fatal(err)
			}
			driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
			if driver.Applied(ctx, endpoint, true) == nil {
				t.Fatal("invalid lease accepted")
			}
		})
	}
}

func TestProbeConsumerRejectsConcurrentListenerMutation(t *testing.T) {
	for _, mutate := range []bool{false, true} {
		t.Run(map[bool]string{false: "stable", true: "resource-version-changed"}[mutate], func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			cell, _ := membershipFixture(t, endpoint, now)
			driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
			driver.ProbeEndpoint = func(ctx context.Context, endpoint *connect.ConnectEndpoint, before ListenerObservation, _ bool) error {
				if before.ResourceVersion == "" || before.UID != endpoint.Spec.Assignment.ListenerRef.UID {
					t.Fatal("missing listener observation")
				}
				if !mutate {
					return nil
				}
				listener := galacticObject("EdgeListener", "masque", "public")
				if err := cell.Get(ctx, client.ObjectKeyFromObject(listener), listener); err != nil {
					return err
				}
				listener.SetAnnotations(map[string]string{"status-changed": "true"})
				return cell.Update(ctx, listener)
			}
			err := driver.Probe(ctx, endpoint)
			if mutate && err == nil {
				t.Fatal("changed listener accepted")
			}
			if !mutate && err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRoutingWaitsForLegacyAliasRemovalBeforePublication(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	endpoint := endpointFixture()
	cell, _ := membershipFixture(t, endpoint, now)
	project := resourceClient(t)
	route := object(recordGVK, endpoint.Namespace, endpoint.Name+"-route")
	route.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
	if err := project.Create(ctx, route); err != nil {
		t.Fatal(err)
	}
	driver := &KubernetesDriver{Project: project, Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
	if driver.Route(ctx, endpoint, true) == nil {
		t.Fatal("accepted pending alias removal")
	}
	if err := project.Get(ctx, client.ObjectKey{Namespace: endpoint.Namespace, Name: endpoint.Name + "-route"}, object(recordGVK, endpoint.Namespace, endpoint.Name+"-route")); err == nil {
		t.Fatal("unsafe route retained")
	}
	for _, suffix := range []string{"-route-a", "-route-aaaa"} {
		addr := object(recordGVK, endpoint.Namespace, endpoint.Name+suffix)
		if err := project.Get(ctx, client.ObjectKeyFromObject(addr), addr); !apierrors.IsNotFound(err) {
			t.Fatal("address published before alias removal confirmed", err)
		}
	}
}

func TestDirectRouteFamilies(t *testing.T) {
	for _, mode := range []string{"IPv4", "IPv6", "dual"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			addresses := &endpoint.Spec.Assignment.Addresses
			if mode == "IPv4" {
				addresses.IPv6 = ""
			}
			if mode == "IPv6" {
				addresses.IPv4 = ""
			}
			cell, _ := membershipFixture(t, endpoint, now)
			zone := object(recordGVK, endpoint.Namespace, "shared-zone")
			zone.SetKind("DNSZone")
			zone.Object["spec"] = map[string]any{"domainName": "connect.example.test"}
			challenge := object(recordGVK, endpoint.Namespace, endpoint.Name+"-challenge")
			challenge.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
			project := resourceClient(t, zone, challenge)
			driver := KubernetesDriver{Project: project, Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Zone: zone.GetName(), Domain: "connect.example.test", Now: func() time.Time { return now }}
			for range 2 {
				if err := driver.Route(ctx, endpoint, true); err != nil {
					t.Fatal(err)
				}
			}
			for kind, value := range map[string]string{"A": addresses.IPv4, "AAAA": addresses.IPv6} {
				field := strings.ToLower(kind)
				route := object(recordGVK, endpoint.Namespace, endpoint.Name+"-route-"+field)
				err := project.Get(ctx, client.ObjectKeyFromObject(route), route)
				if value == "" {
					if !apierrors.IsNotFound(err) {
						t.Fatalf("unexpected %s: %v", kind, err)
					}
					continue
				}
				want := map[string]any{"dnsZoneRef": map[string]any{"name": zone.GetName()}, "recordType": kind, "records": []any{map[string]any{"name": "endpoint", "ttl": int64(60), field: map[string]any{"content": value}}}}
				if err != nil || !owned(endpoint, route) || !reflect.DeepEqual(route.Object["spec"], want) {
					t.Fatalf("unexpected %s record: %v, %v", kind, route, err)
				}
			}
			if err := driver.Route(ctx, endpoint, false); err == nil {
				t.Fatal("did not wait for deletion confirmation")
			}
			if err := driver.Route(ctx, endpoint, false); err != nil {
				t.Fatal(err)
			}
			if err := project.Get(ctx, client.ObjectKeyFromObject(challenge), challenge); err != nil {
				t.Fatal("challenge withdrawn with routes", err)
			}
		})
	}
}

type listenerLifecycleDriver struct {
	*KubernetesDriver
	certificate Certificate
}

func (driver listenerLifecycleDriver) Certificate(context.Context, *connect.ConnectEndpoint) (Certificate, error) {
	return driver.certificate, nil
}
func (driver listenerLifecycleDriver) Apply(context.Context, *connect.ConnectEndpoint, bool) error {
	return nil
}
func (driver listenerLifecycleDriver) Prune(context.Context, *connect.ConnectEndpoint) error {
	return nil
}

func TestPublishedListenerFailureWithdrawsOnlyOwnedDNS(t *testing.T) {
	for _, scenario := range []string{"wrong-vip", "listener-identity", "foreign-replacement", "probe-propagation"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			endpoint := endpointFixture()
			endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
			endpoint.Status.CertificateRef.Name = endpoint.Name
			expires, verified := metav1.NewTime(now.Add(time.Hour)), metav1.NewTime(now)
			endpoint.Status.NotAfter, endpoint.Status.VerifiedAt = &expires, &verified
			setReady(endpoint, true, "Ready")
			cell, _ := membershipFixture(t, endpoint, now)
			route := object(recordGVK, endpoint.Namespace, endpoint.Name+"-route-a")
			route.SetUID("owned-route")
			route.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
			unrelated := object(recordGVK, endpoint.Namespace, "shared-frontend")
			unrelated.SetUID("shared-route")
			zone := object(recordGVK, endpoint.Namespace, "shared-zone")
			zone.SetKind("DNSZone")
			zone.Object["spec"] = map[string]any{"domainName": "connect.example.test"}
			if scenario == "foreign-replacement" {
				route.SetLabels(map[string]string{OwnerLabel: "other"})
				route.SetUID("replacement")
			}
			project := resourceClient(t, endpoint, route, unrelated, zone)
			driver := listenerLifecycleDriver{KubernetesDriver: &KubernetesDriver{Project: project, Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Zone: zone.GetName(), Domain: "connect.example.test", Now: func() time.Time { return now }}, certificate: Certificate{Revision: "cert", NotAfter: expires.Time}}
			driver.ProbeEndpoint = func(context.Context, *connect.ConnectEndpoint, ListenerObservation, bool) error {
				return fmt.Errorf("DNS propagation pending")
			}
			switch scenario {
			case "wrong-vip", "foreign-replacement":
				listener := galacticObject("EdgeListener", "masque", "public")
				if err := cell.Get(ctx, client.ObjectKeyFromObject(listener), listener); err != nil {
					t.Fatal(err)
				}
				if err := unstructured.SetNestedStringSlice(listener.Object, []string{"192.0.2.11"}, "spec", "addresses"); err != nil {
					t.Fatal(err)
				}
				if err := cell.Update(ctx, listener); err != nil {
					t.Fatal(err)
				}
			case "listener-identity":
				listener := galacticObject("EdgeListener", "masque", "public")
				if err := cell.Get(ctx, client.ObjectKeyFromObject(listener), listener); err != nil {
					t.Fatal(err)
				}
				if err := cell.Delete(ctx, listener); err != nil {
					t.Fatal(err)
				}
				listener.SetResourceVersion("")
				listener.SetUID("replacement")
				if err := cell.Create(ctx, listener); err != nil {
					t.Fatal(err)
				}
			}
			reconciler := &Reconciler{Project: project, Driver: driver, Now: driver.Now, ExpiryMargin: 5 * time.Minute}
			for range 2 {
				if err := reconciler.Reconcile(ctx, client.ObjectKeyFromObject(endpoint)); err == nil {
					t.Fatal("failed verification accepted")
				}
				if err := project.Get(ctx, client.ObjectKeyFromObject(endpoint), endpoint); err != nil {
					t.Fatal(err)
				}
				if Ready(endpoint, now, 5*time.Minute) || endpoint.Status.VerifiedAt != nil {
					t.Fatal("failed listener remains Ready")
				}
			}
			err := project.Get(ctx, client.ObjectKeyFromObject(route), route)
			if scenario == "wrong-vip" || scenario == "listener-identity" {
				if !apierrors.IsNotFound(err) {
					t.Fatal("unsafe owned publication retained", err)
				}
			} else if err != nil {
				t.Fatal("foreign or propagation-pending publication deleted", err)
			}
			if err := project.Get(ctx, client.ObjectKeyFromObject(unrelated), unrelated); err != nil || unrelated.GetUID() != "shared-route" {
				t.Fatal("unrelated DNS changed", err)
			}
			service := galacticObject("EdgeService", "ingress", "public")
			if err := cell.Get(ctx, client.ObjectKeyFromObject(service), service); err != nil {
				t.Fatal("shared listener service removed", err)
			}
		})
	}
}

func TestDrainingBackendStillRequiresForwardingStop(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	endpoint := endpointFixture()
	endpoint.Status.Revision, endpoint.Status.CertificateRevision = 4, "cert"
	cell, registration := membershipFixture(t, endpoint, now)
	attachment := galacticObject("EdgeAttachment", "masque", "ingress-pod-a")
	if err := cell.Get(ctx, client.ObjectKeyFromObject(attachment), attachment); err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedSlice(attachment.Object, listenerConditions("Ready", "Programmed", "Draining"), "status", "conditions")
	_ = unstructured.SetNestedField(attachment.Object, now.Add(time.Minute).Format(time.RFC3339), "status", "drainDeadline")
	if err := cell.Update(ctx, attachment); err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedField(registration.Object, false, "spec", "enabled")
	acks, _, _ := unstructured.NestedSlice(registration.Object, "status", "instances")
	acks[0].(map[string]any)["state"] = "Disabled"
	driver := &KubernetesDriver{Cells: map[string]client.Client{"cell-a": cell}, RuntimeNamespace: "masque", Now: func() time.Time { return now }}
	for _, stopped := range []bool{false, true} {
		acks[0].(map[string]any)["forwardingStopped"] = stopped
		_ = unstructured.SetNestedSlice(registration.Object, acks, "status", "instances")
		if err := cell.Update(ctx, registration); err != nil {
			t.Fatal(err)
		}
		err := driver.Applied(ctx, endpoint, false)
		if stopped && err != nil {
			t.Fatal(err)
		}
		if !stopped && err == nil {
			t.Fatal("draining live sessions assumed stopped")
		}
	}
}
