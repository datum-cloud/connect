package endpoints

import (
	"context"
	"errors"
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
