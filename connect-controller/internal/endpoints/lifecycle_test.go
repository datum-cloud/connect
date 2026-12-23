package endpoints

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type driverFixture struct {
	certificate Certificate
	fail        string
	calls       []string
	removed     bool
}

type rotatingDriver struct {
	driverFixture
	priorProbeFails bool
}

func (*driverFixture) ProbePrevious(context.Context, *connect.ConnectEndpoint) error {
	return errors.New("no prior evidence")
}

func (driver *rotatingDriver) ProbePrevious(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	prior := endpoint.DeepCopy()
	prior.Status.Revision, prior.Status.CertificateRevision = endpoint.Status.PreviousServing.Revision, endpoint.Status.PreviousServing.CertificateRevision
	return driver.Probe(ctx, prior)
}

func (driver *rotatingDriver) Applied(_ context.Context, endpoint *connect.ConnectEndpoint, _ bool) error {
	if endpoint.Status.CertificateRevision != "old" {
		return errors.New("new registration pending")
	}
	return nil
}

func (driver *rotatingDriver) Probe(_ context.Context, endpoint *connect.ConnectEndpoint) error {
	if driver.priorProbeFails || endpoint.Status.CertificateRevision != "old" || endpoint.Status.Revision != 1 {
		return errors.New("no fresh evidence")
	}
	return nil
}

func TestRotationPreservesDNSOnlyForVerifiedUnexpiredPriorRevision(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	endpoint := endpointFixture()
	endpoint.Status.CertificateRef.Name = endpoint.Name
	endpoint.Status.Revision = 1
	endpoint.Status.CertificateRevision = "old"
	expires := metav1.NewTime(now.Add(time.Hour))
	endpoint.Status.NotAfter = &expires
	project := projectFixture(t, endpoint)
	driver := &rotatingDriver{driverFixture: driverFixture{certificate: Certificate{Revision: "new", NotAfter: now.Add(2 * time.Hour)}}}
	key := client.ObjectKeyFromObject(endpoint)
	reconcile := func() error {
		r := Reconciler{Project: project, Driver: driver, Now: func() time.Time { return now }, ExpiryMargin: 5 * time.Minute}
		return r.Reconcile(ctx, key)
	}
	if err := reconcile(); err != nil {
		t.Fatal(err)
	}
	if err := reconcile(); err == nil || slices.Contains(driver.calls, "withdraw") {
		t.Fatal("eligible serving revision was withdrawn", driver.calls, err)
	}
	if err := project.Get(ctx, key, endpoint); err != nil || Ready(endpoint, now, 5*time.Minute) {
		t.Fatal("pending revision advertised ready", err)
	}
	driver.priorProbeFails = true
	driver.calls = nil
	if err := reconcile(); err == nil || !slices.Contains(driver.calls, "withdraw") {
		t.Fatal("unverified prior retained DNS", driver.calls, err)
	}
	driver.priorProbeFails = false
	driver.calls = nil
	now = now.Add(56 * time.Minute)
	if err := reconcile(); err == nil || !slices.Contains(driver.calls, "withdraw") {
		t.Fatal("expiring prior retained DNS", driver.calls, err)
	}
}

func (fixture *driverFixture) call(name string) error {
	fixture.calls = append(fixture.calls, name)
	if fixture.fail == name {
		return errors.New("dependency unavailable")
	}
	return nil
}
func (fixture *driverFixture) Certificate(context.Context, *connect.ConnectEndpoint) (Certificate, error) {
	return fixture.certificate, fixture.call("certificate")
}
func (fixture *driverFixture) Apply(_ context.Context, _ *connect.ConnectEndpoint, enabled bool) error {
	if enabled {
		return fixture.call("apply")
	}
	return fixture.call("disable")
}
func (fixture *driverFixture) Applied(_ context.Context, _ *connect.ConnectEndpoint, enabled bool) error {
	if enabled {
		return fixture.call("applied")
	}
	return fixture.call("stopped")
}
func (fixture *driverFixture) Route(_ context.Context, _ *connect.ConnectEndpoint, enabled bool) error {
	if enabled {
		return fixture.call("route")
	}
	return fixture.call("withdraw")
}
func (fixture *driverFixture) Probe(context.Context, *connect.ConnectEndpoint) error {
	return fixture.call("probe")
}
func (fixture *driverFixture) Prune(context.Context, *connect.ConnectEndpoint) error {
	return fixture.call("prune")
}
func (fixture *driverFixture) RemoveDelivery(context.Context, *connect.ConnectEndpoint) (bool, error) {
	return fixture.removed, fixture.call("remove-delivery")
}
func (fixture *driverFixture) RemoveCertificate(context.Context, *connect.ConnectEndpoint) (bool, error) {
	return fixture.removed, fixture.call("remove-certificate")
}

func endpointFixture() *connect.ConnectEndpoint {
	return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Name: "endpoint", Namespace: "service", UID: "reservation-uid", Annotations: map[string]string{allocationScopeAnnotation: locationScope}}, Spec: connect.ConnectEndpointSpec{CustomerProjectUID: "customer-uid", GatewayUID: "gateway-uid", Metro: "dfw", Hostname: "endpoint.connect.example.test", CustomerProject: "customer", GatewayNamespace: "default", GatewayName: "gateway", Lifecycle: "Active", Assignment: connect.EndpointAssignment{Cell: "cell-a", Provider: "shared", ProviderUID: "provider-uid", Frontend: "a.example.test", ListenerRef: connect.EndpointListenerReference{Namespace: "masque", Name: "public", UID: "listener-uid", ServiceRef: connect.EndpointVPCReference{Namespace: "ingress", Name: "public", UID: "service-uid"}, TCPBackendPort: 8443, UDPBackendPort: 8443}, Addresses: connect.EndpointAddresses{IPv4: "192.0.2.10", IPv6: "2001:db8::10"}}}}
}

func projectFixture(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&connect.ConnectEndpoint{}, &connect.ConnectGrant{}).WithObjects(objects...).Build()
}

func TestLocationKeys(t *testing.T) {
	keys, err := locationKeys(map[string]string{"location-b": "location-b", "location-a": "location-a"})
	if err != nil || !slices.Equal(keys, []string{"location-a", "location-b"}) {
		t.Fatalf("unexpected location keys %v: %v", keys, err)
	}
	for _, invalid := range []map[string]string{{"location-a": "dfw"}, {"location-a": ""}, {"": ""}} {
		if _, err := locationKeys(invalid); err == nil {
			t.Fatalf("accepted invalid location keys %v", invalid)
		}
	}
}

func TestReservationIdentity(t *testing.T) {
	ctx := context.Background()
	project := projectFixture(t)
	spec := endpointFixture().Spec
	first, err := Reserve(ctx, project, "service", "connect.example.test", spec)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Reserve(ctx, project, "service", "connect.example.test", spec)
	if err != nil || first.Name != again.Name {
		t.Fatal("retry allocated different reservation", err)
	}
	spec.GatewayUID = "replacement"
	replacement, err := Reserve(ctx, project, "service", "connect.example.test", spec)
	if err != nil || replacement.Spec.Hostname == first.Spec.Hostname {
		t.Fatal("recreated gateway reused hostname", err)
	}
	spec.CustomerProjectUID = "other-tenant"
	other, err := Reserve(ctx, project, "service", "connect.example.test", spec)
	if err != nil || other.Name == replacement.Name {
		t.Fatal("tenant identity collision", err)
	}
	first.Spec.Lifecycle = "Deleting"
	if err := project.Update(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, err := Reserve(ctx, project, "service", "connect.example.test", first.Spec); err == nil {
		t.Fatal("retired reservation reactivated")
	}
}

func TestReadinessRotationAndFailureGates(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	endpoint := endpointFixture()
	project := projectFixture(t, endpoint)
	driver := &driverFixture{certificate: Certificate{Revision: "first", NotAfter: now.Add(24 * time.Hour)}}
	reconciler := &Reconciler{Project: project, Driver: driver, Now: func() time.Time { return now }, ExpiryMargin: 5 * time.Minute, DNSDrain: time.Minute}
	key := client.ObjectKeyFromObject(endpoint)
	for range 3 {
		if err := reconciler.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if !Ready(endpoint, now, 5*time.Minute) {
		t.Fatal("endpoint never became ready")
	}
	for _, gate := range []string{"certificate", "apply", "applied", "route", "probe", "prune"} {
		driver.fail = gate
		if err := reconciler.Reconcile(ctx, key); err == nil {
			t.Fatalf("%s failure ignored", gate)
		}
		if err := project.Get(ctx, key, endpoint); err != nil {
			t.Fatal(err)
		}
		if Ready(endpoint, now, 5*time.Minute) {
			t.Fatalf("%s failure remained ready", gate)
		}
	}
	driver.fail = ""
	driver.certificate = Certificate{Revision: "emergency-shorter", NotAfter: now.Add(time.Hour)}
	if err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Status.Revision != 2 || endpoint.Status.Ready {
		t.Fatal("rekey failed to fence readiness", endpoint.Status)
	}
	if err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if !Ready(endpoint, now, 5*time.Minute) {
		t.Fatal("shorter rekey not accepted")
	}
	now = now.Add(56 * time.Minute)
	driver.fail = "certificate"
	driver.calls = nil
	if err := reconciler.Reconcile(ctx, key); err == nil {
		t.Fatal("failed issuance should block")
	}
	if len(driver.calls) == 0 || driver.calls[0] != "withdraw" {
		t.Fatal("failed renewal prevented expiring DNS withdrawal", driver.calls)
	}
}

func TestCleanupWaitsForForwardingAndEveryRemoval(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	endpoint := endpointFixture()
	endpoint.Spec.Lifecycle = "Deleting"
	endpoint.Status.Revision = 7
	project := projectFixture(t, endpoint)
	driver := &driverFixture{fail: "stopped"}
	reconciler := &Reconciler{Project: project, Driver: driver, Now: func() time.Time { return now }, DNSDrain: time.Minute}
	reconciler.ObserveWithdrawal = absentFixture(&now)
	key := client.ObjectKeyFromObject(endpoint)
	if err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.Reconcile(ctx, key); err == nil {
		t.Fatal("missing forwarding ack ignored")
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Status.CleanupStep != "Disable" || endpoint.Status.Revision != 8 {
		t.Fatal(endpoint.Status)
	}
	driver.fail = "withdraw"
	if err := reconciler.Reconcile(ctx, key); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * reconciler.DNSDrain)
	if err := reconciler.Reconcile(ctx, key); err == nil {
		t.Fatal("failed DNS withdrawal ignored")
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Status.CleanupStep != "Withdraw" || endpoint.Status.WithdrawnAt != nil || endpoint.Spec.Lifecycle != "Deleting" {
		t.Fatal("started drain or retired during DNS failure", endpoint.Status)
	}
	driver.fail = ""
	for range 2 {
		if err := reconciler.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Status.CleanupStep != "Drain" {
		t.Fatal("cached DNS drain skipped", endpoint.Status)
	}
	now = now.Add(2 * time.Minute)
	for range 2 {
		if err := reconciler.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Status.CleanupStep != "Delivery" {
		t.Fatal("lost cell did not retain cleanup", endpoint.Status)
	}
	driver.removed = true
	for range 3 {
		if err := reconciler.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Spec.Lifecycle != "Retired" {
		t.Fatal("hostname tombstone missing", endpoint.Spec)
	}
}

// refusingDriver is a driver whose certificate request the certificates
// controller will not issue.
type refusingDriver struct{ *driverFixture }

func (refusingDriver) Certificate(context.Context, *connect.ConnectEndpoint) (Certificate, error) {
	return Certificate{}, &certificateRefused{reason: "InvalidSpec", message: "denied suffix"}
}

// A refusal is a wait on the watched certificate request in the managed path
// too, so it is reported on the endpoint and is not a failure.
func TestManagedCertificateRefusalIsAWait(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	endpoint := endpointFixture()
	project := projectFixture(t, endpoint)
	reconciler := &Reconciler{Project: project, Driver: refusingDriver{&driverFixture{}}, Now: func() time.Time { return now }, ExpiryMargin: 5 * time.Minute, DNSDrain: time.Minute}
	key := client.ObjectKeyFromObject(endpoint)
	var err error
	for range 3 {
		err = reconciler.Reconcile(ctx, key)
	}
	var refused *certificateRefused
	if !errors.As(err, &refused) || !isWaiting(err) {
		t.Fatalf("refusal returned %v; want a wait carrying the refusal", err)
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if ready := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready"); ready == nil || ready.Reason != "CertificatePending" {
		t.Fatalf("endpoint Ready %+v, want CertificatePending", ready)
	}
	svc := &Service{}
	failed := false
	ctx, wake := withWakeup(ctx)
	svc.step(ctx, &failed, "test", err, "step")
	if failed || wake.earliest() != 0 || wake.waitsUnwatched() {
		t.Fatalf("a refusal counted as a failure (%v) or asked for a timer (%s, unwatched %v)", failed, wake.earliest(), wake.waitsUnwatched())
	}
}
