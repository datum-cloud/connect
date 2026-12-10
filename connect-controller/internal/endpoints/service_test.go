package endpoints

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type unavailableReader struct{ client.Client }

func TestBlockedReactivationDoesNotDelayOtherLocationRemoval(t *testing.T) {
	ctx := context.Background()
	restored := endpointFixture()
	restored.Name = Name(restored.Spec.CustomerProjectUID, restored.Spec.GatewayUID, restored.Spec.Metro)
	restored.Spec.Lifecycle, restored.Status.CleanupStep = "Retired", "Retired"
	removed := endpointFixture()
	removed.Spec.Metro, removed.UID = "iad", "other-reservation"
	removed.Name = Name(removed.Spec.CustomerProjectUID, removed.Spec.GatewayUID, removed.Spec.Metro)
	project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "customer")
	project.SetUID("customer-uid")
	store := projectFixture(t, restored, removed)
	service := Service{Root: resourceClient(t, project), Namespace: "service", Provision: true, Reconciler: &Reconciler{Project: store, Driver: &driverFixture{}, Now: time.Now}}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "default", UID: "gateway-uid"}}
	if err := service.Sync(ctx, resourceClient(t), "customer", gateway, map[string]string{restored.Spec.Metro: restored.Spec.Metro}); err == nil {
		t.Fatal("reactivation accepted without DNS evidence")
	}
	for reservation, want := range map[*connect.ConnectEndpoint]string{restored: "Retired", removed: "Deleting"} {
		if err := store.Get(ctx, client.ObjectKeyFromObject(reservation), reservation); err != nil || reservation.Spec.Lifecycle != want {
			t.Fatalf("%s: want %s, got %s (err %v)", reservation.Name, want, reservation.Spec.Lifecycle, err)
		}
	}
}

func TestReachabilityFailsClosed(t *testing.T) {
	vpc := connect.EndpointVPCReference{Namespace: "vpcs", Name: "one", UID: "vpc-uid"}
	mapping := Reachability{NetworkUID: "network", Cell: "cell", VPC: vpc}
	for name, mappings := range map[string][]Reachability{
		"missing":       nil,
		"other cell":    {{NetworkUID: "network", Cell: "other", VPC: vpc}},
		"other network": {{NetworkUID: "other", Cell: "cell", VPC: vpc}},
		"ambiguous":     {mapping, mapping},
		"incomplete":    {{NetworkUID: "network", Cell: "cell", VPC: connect.EndpointVPCReference{UID: "uid"}}},
	} {
		t.Run(name, func(t *testing.T) {
			service := &Service{Reachability: mappings}
			if _, err := service.ResolveVPC("network", "cell"); err == nil {
				t.Fatal("invalid reachability accepted")
			}
		})
	}
	service := &Service{Reachability: []Reachability{mapping}}
	if actual, err := service.ResolveVPC("network", "cell"); err != nil || actual != vpc {
		t.Fatal("valid reachability rejected", err)
	}
}

func TestLegacyAllocationRequiresExplicitMigration(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name, lifecycle, selected string
		provision, deleting       bool
	}{
		{"active without provisioning", "Active", "location-a", false, false},
		{"active without capacity", "Active", "location-a", true, false},
		{"retired same name", "Retired", "dfw", true, false},
		{"deleting gateway", "Active", "location-a", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			legacy := endpointFixture()
			delete(legacy.Annotations, allocationScopeAnnotation)
			legacy.Name = Name(legacy.Spec.CustomerProjectUID, legacy.Spec.GatewayUID, legacy.Spec.Metro)
			legacy.Spec.Lifecycle = test.lifecycle
			if test.lifecycle == "Retired" {
				legacy.Status.CleanupStep = "Retired"
			}
			store := projectFixture(t, legacy)
			project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "customer")
			project.SetUID("customer-uid")
			gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "default", UID: "gateway-uid"}}
			if test.deleting {
				now := metav1.Now()
				gateway.DeletionTimestamp = &now
			}
			service := &Service{Root: resourceClient(t, project), Namespace: "service", Provision: test.provision, Reconciler: &Reconciler{Project: store}}
			before := &connect.ConnectEndpoint{}
			if err := store.Get(ctx, client.ObjectKeyFromObject(legacy), before); err != nil {
				t.Fatal(err)
			}
			err := service.Sync(ctx, resourceClient(t), "customer", gateway, map[string]string{test.selected: test.selected})
			if (err == nil) != test.deleting {
				t.Fatalf("unexpected Sync result: %v", err)
			}
			if !test.deleting && !strings.Contains(err.Error(), "migration") {
				t.Fatalf("expected migration error rather than a provisioning or reactivation failure: %v", err)
			}
			var after connect.ConnectEndpointList
			if err := store.List(ctx, &after); err != nil || len(after.Items) != 1 {
				t.Fatalf("expected only the original reservation: %v, %v", after.Items, err)
			}
			if test.deleting {
				if after.Items[0].Spec.Lifecycle != "Deleting" {
					t.Fatalf("legacy allocation not draining: %s", after.Items[0].Spec.Lifecycle)
				}
			} else if !reflect.DeepEqual(before, &after.Items[0]) {
				t.Fatal("legacy allocation changed without migration")
			}
		})
	}
}

func (reader unavailableReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("temporary API failure")
}

func TestServiceLocationAllocationsAndDurableOwnership(t *testing.T) {
	ctx := context.Background()
	endpoint := endpointFixture()
	project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", endpoint.Spec.CustomerProject)
	project.SetUID("customer-uid")
	root := resourceClient(t, project)
	network := object(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"}, "default", "network")
	network.SetUID("network-uid")
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gateway", UID: "gateway-uid"}, Spec: connect.ConnectGatewaySpec{NetworkRef: "network"}}
	placement := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}, Namespace: "default", Name: "placement", Labels: map[string]string{"connect.datum.net/gateway": "gateway"}}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: "gateway", LocationRef: "location-a"}, Status: connect.ConnectGatewayPlacementStatus{AssignmentRef: "private-reservation"}}
	second := placement.DeepCopy()
	second.Name, second.Spec.LocationRef = "placement-b", "location-b"
	customer := resourceClient(t, gateway, network, placement, second)
	serviceProject := resourceClient(t)
	otherAssignment := endpoint.Spec.Assignment
	otherAssignment.Cell = "cell-b"
	service := &Service{Root: root, Namespace: "service", Domain: "connect.example.test", Provision: true, Reconciler: &Reconciler{Project: serviceProject, Now: time.Now}, Customer: func(context.Context, string) (client.Client, error) { return customer, nil }, Capacity: []Capacity{{Metro: "location-b", Assignment: otherAssignment}, {Metro: "location-a", Assignment: endpoint.Spec.Assignment}}}
	locations := map[string]string{"location-a": "location-a", "location-b": "location-b"}
	if err := service.Sync(ctx, customer, "customer", gateway, map[string]string{"location-a": "dfw"}); err == nil {
		t.Fatal("Sync accepted a nonidentity mapping")
	}
	first := map[string]*connect.ConnectEndpoint{}
	for attempt := range 2 {
		if err := service.Sync(ctx, customer, "customer", gateway, locations); err != nil {
			t.Fatal(err)
		}
		var reservations connect.ConnectEndpointList
		if err := serviceProject.List(ctx, &reservations); err != nil || len(reservations.Items) != 2 {
			t.Fatalf("expected two reservations, got %d: %v", len(reservations.Items), err)
		}
		for _, reservation := range reservations.Items {
			location := reservation.Spec.Metro
			want := endpoint.Spec.Assignment
			current := placement
			if location == "location-b" {
				want, current = otherAssignment, second
			}
			if locations[location] == "" || reservation.Annotations[allocationScopeAnnotation] != locationScope || !reflect.DeepEqual(reservation.Spec.Assignment, want) || reservation.Spec.Hostname == "" {
				t.Fatalf("unexpected reservation for %q: %+v", location, reservation.Spec)
			}
			if err := customer.Get(ctx, client.ObjectKeyFromObject(current), current); err != nil || current.Status.AssignmentRef != "" || current.Status.Hostname != reservation.Spec.Hostname || current.Status.Metro != location {
				t.Fatalf("unexpected placement for %s: %+v, %v", location, current.Status, err)
			}
			if attempt == 0 {
				first[location] = reservation.DeepCopy()
			} else if prior := first[location]; prior == nil || prior.Name != reservation.Name || prior.UID != reservation.UID || !reflect.DeepEqual(prior.Spec, reservation.Spec) {
				t.Fatalf("reservation changed on retry for %s", location)
			}
		}
		if len(first) != 2 || first["location-a"].Spec.Hostname == first["location-b"].Spec.Hostname {
			t.Fatal("expected distinct location hostnames")
		}
	}
	reserved := first["location-a"]
	if reserved.Spec.Hostname == reserved.Name+".connect.example.test" {
		t.Fatal("public hostname exposes UID-derived reservation")
	}
	if err := customer.Delete(ctx, network); err != nil {
		t.Fatal(err)
	}
	if err := service.Sync(ctx, customer, "customer", gateway, locations); err != nil {
		t.Fatal("network deletion affected shared endpoint", err)
	}
	if reserved.Spec.Assignment.Cell != "cell-a" || len(reserved.OwnerReferences) != 0 {
		t.Fatal("assignment or durable ownership incorrect")
	}
	service.Root = unavailableReader{root}
	if gone, err := service.ownerGone(ctx, reserved); gone || err == nil {
		t.Fatal("outage treated as deletion")
	}
	driver := &driverFixture{fail: "certificate"}
	service.Reconciler.Driver = driver
	service.Reconciler.Now = time.Now
	reserved.Status.CertificateRef.Name = reserved.Name
	if err := serviceProject.Status().Update(ctx, reserved); err != nil {
		t.Fatal(err)
	}
	if err := service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(driver.calls) != 1 || driver.calls[0] != "certificate" {
		t.Fatal("customer API outage blocked independent renewal")
	}
	service.Root = root
	if gone, err := service.ownerGone(ctx, reserved); gone || err != nil {
		t.Fatal("live owner missing", err)
	}
	if err := root.Delete(ctx, project); err != nil {
		t.Fatal(err)
	}
	if gone, err := service.ownerGone(ctx, reserved); !gone || err != nil {
		t.Fatal("deleted project not detected", err)
	}
	if err := serviceProject.Get(ctx, client.ObjectKeyFromObject(reserved), reserved); err != nil {
		t.Fatal("reservation disappeared with customer", err)
	}
}

func TestRetiredEndpointReactivationStartsNewCredentialEpoch(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	endpoint := endpointFixture()
	endpoint.Status = connect.ConnectEndpointStatus{Phase: "Retired", Revision: 8, ActivationRevision: 1, CleanupStep: "Retired", CertificateRef: connect.EndpointCertificateReference{Name: endpoint.Name, UID: "old-cert"}}
	endpoint.Status.DeliveryReceipts = []connect.EndpointDeliveryReceipt{{State: "Removed", APIVersion: "v1", Kind: "Secret", Namespace: "masque", Name: "old-secret", UID: "old-uid", ContentDigest: "old-digest"}}
	project := projectFixture(t, endpoint)
	reconciler := &Reconciler{Project: project, Driver: &driverFixture{certificate: Certificate{Revision: "new-cert", NotAfter: now.Add(time.Hour)}}, Now: func() time.Time { return now }, ExpiryMargin: time.Minute}
	reconciler.ObserveWithdrawal = absentFixture(&now)
	key := client.ObjectKeyFromObject(endpoint)
	if err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Status.ActivationRevision != 9 || endpoint.Status.CertificateRef.UID != "" || endpoint.Status.Ready || endpoint.Status.CleanupStep != "" {
		t.Fatal("old authorization leaked into reactivation", endpoint.Status)
	}
	if len(endpoint.Status.DeliveryReceipts) != 1 || endpoint.Status.DeliveryReceipts[0].State != "Removed" || endpoint.Status.DeliveryReceipts[0].UID != "old-uid" {
		t.Fatal("reactivation erased cleanup history")
	}
	if err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Status.Revision != 9 || endpoint.Spec.Assignment.Cell != "cell-a" {
		t.Fatal("reactivation lost fence or selected cell")
	}
}
