package endpoints

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func absentFixture(now *time.Time) func(context.Context, *connect.ConnectEndpoint) (WithdrawalObservation, error) {
	return func(_ context.Context, endpoint *connect.ConnectEndpoint) (WithdrawalObservation, error) {
		return WithdrawalObservation{Hostname: endpoint.Spec.Hostname, Absent: true, AbsenceEpoch: "epoch", MaxServedTTL: time.Minute, ObservedAt: *now}, nil
	}
}

func TestWithdrawalRestartAndReappearance(t *testing.T) {
	ctx := context.Background()
	endpoint := endpointFixture()
	endpoint.Spec.Lifecycle = "Deleting"
	endpoint.Status.CleanupStep = "Withdraw"
	project := projectFixture(t, endpoint)
	key := client.ObjectKeyFromObject(endpoint)
	now := time.Date(2026, 11, 30, 1, 0, 0, 750000000, time.UTC)
	observation := WithdrawalObservation{Hostname: endpoint.Spec.Hostname, Absent: true, AbsenceEpoch: "initial", MaxServedTTL: 7 * time.Minute}
	var authorityErr error
	step := func(wantStep string, wantError bool) {
		t.Helper()
		// Construct a fresh controller on every step; only the API object survives.
		reconciler := Reconciler{Project: project, Driver: &driverFixture{removed: true}, Now: func() time.Time { return now }, DNSDrain: time.Minute, ObserveWithdrawal: func(context.Context, *connect.ConnectEndpoint) (WithdrawalObservation, error) {
			observation.ObservedAt = now
			return observation, authorityErr
		}}
		err := reconciler.Reconcile(ctx, key)
		if (err != nil) != wantError {
			t.Fatalf("error=%v", err)
		}
		if err := project.Get(ctx, key, endpoint); err != nil {
			t.Fatal(err)
		}
		if endpoint.Status.CleanupStep != wantStep || endpoint.Spec.Lifecycle != "Deleting" {
			t.Fatal(endpoint.Status, endpoint.Spec.Lifecycle)
		}
	}
	step("Drain", false)
	deadline := endpoint.Status.DNSDrainUntil.Time
	if deadline.Before(now.Add(observation.MaxServedTTL)) {
		t.Fatal("rounded deadline down", deadline)
	}
	observation.MaxServedTTL = time.Minute
	now = deadline.Add(-time.Nanosecond)
	step("Drain", false)
	if !endpoint.Status.DNSDrainUntil.Time.Equal(deadline) {
		t.Fatal("shortened persisted deadline")
	}
	now = deadline
	observation.AbsenceEpoch = "republished-while-offline"
	step("Drain", false)
	now = endpoint.Status.DNSDrainUntil.Time
	authorityErr = errors.New("partial authority outage")
	step("Drain", true)
	if endpoint.Status.DNSDrainUntil != nil {
		t.Fatal("retained timer across unknown absence")
	}
	authorityErr = nil
	step("Drain", false)
	now = endpoint.Status.DNSDrainUntil.Time
	step("Delivery", false)
	observation.Absent = false
	step("Delivery", true)
	if endpoint.Status.DNSDrainUntil != nil {
		t.Fatal("reappearance retained deadline")
	}
	observation.Absent = true
	step("Delivery", false)
	now = endpoint.Status.DNSDrainUntil.Time
	step("Certificate", false)
}

// Staging runs without a withdrawal provider: endpoints must still become Ready
// and renew, while cleanup stops after disable and DNS removal and the hostname
// is never released for reuse.
func TestNoWithdrawalProviderServesButNeverReleases(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	endpoint := endpointFixture()
	endpoint.Name = Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro)
	project := projectFixture(t, endpoint)
	key := client.ObjectKeyFromObject(endpoint)
	driver := &driverFixture{removed: true, certificate: Certificate{Revision: "first", NotAfter: now.Add(24 * time.Hour)}}
	reconciler := &Reconciler{Project: project, Driver: driver, Now: func() time.Time { return now }, ExpiryMargin: 5 * time.Minute, DNSDrain: time.Minute}
	for range 3 {
		if err := reconciler.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.Get(ctx, key, endpoint); err != nil || !Ready(endpoint, now, reconciler.ExpiryMargin) {
		t.Fatal("endpoint not ready without a withdrawal provider", err, endpoint.Status)
	}
	driver.certificate = Certificate{Revision: "renewed", NotAfter: now.Add(48 * time.Hour)}
	for range 2 {
		if err := reconciler.Reconcile(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.Get(ctx, key, endpoint); err != nil || !Ready(endpoint, now, reconciler.ExpiryMargin) || endpoint.Status.CertificateRevision != "renewed" {
		t.Fatal("renewal blocked without a withdrawal provider", err, endpoint.Status)
	}
	endpoint.Spec.Lifecycle = "Deleting"
	if err := project.Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	driver.calls = nil
	for range 4 {
		_ = reconciler.Reconcile(ctx, key)
	}
	if err := project.Get(ctx, key, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Spec.Lifecycle != "Deleting" || endpoint.Status.CleanupStep != "Withdraw" {
		t.Fatal("cleanup passed DNS drain without evidence", endpoint.Spec.Lifecycle, endpoint.Status.CleanupStep)
	}
	for _, want := range []string{"disable", "stopped", "withdraw"} {
		if !slices.Contains(driver.calls, want) {
			t.Fatalf("cleanup skipped %s: %v", want, driver.calls)
		}
	}
	for _, forbidden := range []string{"remove-delivery", "remove-certificate"} {
		if slices.Contains(driver.calls, forbidden) {
			t.Fatalf("cleanup ran %s without evidence: %v", forbidden, driver.calls)
		}
	}
	if _, err := Reserve(ctx, project, endpoint.Namespace, "connect.example.test", endpoint.Spec); err == nil {
		t.Fatal("draining reservation reactivated")
	}
}

func TestLegacyCleanupWithoutAuthorityCannotRelease(t *testing.T) {
	for _, step := range []string{"Withdraw", "Drain", "Delivery", "Certificate", "Retired"} {
		t.Run(step, func(t *testing.T) {
			endpoint := endpointFixture()
			endpoint.Spec.Lifecycle = "Deleting"
			endpoint.Status.CleanupStep = step
			driver := &driverFixture{removed: true}
			project := projectFixture(t, endpoint)
			reconciler := Reconciler{Project: project, Driver: driver, Now: time.Now}
			key := client.ObjectKeyFromObject(endpoint)
			if err := reconciler.Reconcile(context.Background(), key); err == nil {
				t.Fatal("missing authority accepted")
			}
			if err := project.Get(context.Background(), key, endpoint); err != nil {
				t.Fatal(err)
			}
			if endpoint.Spec.Lifecycle != "Deleting" || len(driver.calls) != 1 || driver.calls[0] != "withdraw" {
				t.Fatal(endpoint.Spec.Lifecycle, driver.calls)
			}
		})
	}
}
