package endpoints

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func reachabilityEndpoint(name string) *connect.ConnectEndpoint {
	endpoint := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(name + "-uid"), Generation: 1}}
	endpoint.Spec.Hostname = name + ".connect.example.test"
	endpoint.Spec.Assignment.Addresses = connect.EndpointAddresses{IPv4: "192.0.2.10"}
	endpoint.Status.Revision = 1
	endpoint.Status.CertificateRevision = "leaf-" + name
	return endpoint
}

// TestDemandReachabilityChecksDoNotStallHealthyEndpoints runs two endpoints
// whose checks never answer (a filtered UDP 443 waits out the probe timeout)
// next to one healthy endpoint, on real goroutines. Every call returns at
// once, the healthy endpoint becomes reachable and stays so across many
// sweeps and well past Ready's 10s window, and the stuck ones never pass.
func TestDemandReachabilityChecksDoNotStallHealthyEndpoints(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	started := map[string]int{}
	service := &Service{CheckReachability: func(ctx context.Context, hostname, _ string, _ connect.EndpointAddresses) error {
		mu.Lock()
		started[hostname]++
		mu.Unlock()
		if hostname == "healthy.connect.example.test" {
			return nil
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return errors.New("timeout: no recent network activity")
	}}
	defer func() {
		close(release)
		service.WaitReachabilityChecks()
	}()
	healthy := reachabilityEndpoint("healthy")
	stuck := []*connect.ConnectEndpoint{reachabilityEndpoint("stuck-a"), reachabilityEndpoint("stuck-b")}
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)

	sweep := func() error {
		begin := time.Now()
		for _, endpoint := range stuck {
			if err := service.demandReachable(ctx, endpoint, now); err == nil {
				t.Fatalf("%s reachable before any check passed", endpoint.Name)
			}
		}
		err := service.demandReachable(ctx, healthy, now)
		if elapsed := time.Since(begin); elapsed > time.Second {
			t.Fatalf("sweep waited %s on reachability checks", elapsed)
		}
		return err
	}

	// First publish is fail closed: nothing is reachable until its own check
	// has finished and passed.
	if err := sweep(); err == nil {
		t.Fatal("healthy endpoint reachable before its first check finished")
	}
	deadline := time.Now().Add(5 * time.Second)
	for service.probes.get(healthy.UID).passedAt.IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("healthy check never finished while others hung")
		}
		time.Sleep(time.Millisecond)
	}
	for range 90 {
		now = now.Add(2 * time.Second)
		if err := sweep(); err != nil {
			t.Fatalf("healthy endpoint unreachable at +%s while two other checks hung: %v", now.Sub(time.Unix(1_800_000_000, 0)), err)
		}
		// Let the healthy endpoint's repeat checks finish between sweeps.
		for deadline := time.Now().Add(time.Second); service.probes.get(healthy.UID).running && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if started["healthy.connect.example.test"] < 5 {
		t.Fatalf("healthy endpoint checked %d times in 180s, want it rechecked every 30s", started["healthy.connect.example.test"])
	}
	for _, endpoint := range stuck {
		if count := started[endpoint.Spec.Hostname]; count != 1 {
			t.Fatalf("%s started %d checks, want one in flight at a time", endpoint.Name, count)
		}
	}
}

// TestDemandReachabilityAfterRestart keeps a gateway the previous process
// verified Serving reachable while the new process's first check runs, and
// for no longer than the grace period from that verification if no check
// ever passes. A reservation that is not Ready gets no such allowance.
func TestDemandReachabilityAfterRestart(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	service := &Service{CheckReachability: func(context.Context, string, string, connect.EndpointAddresses) error {
		<-hang
		return errors.New("timeout")
	}}
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	serving := reachabilityEndpoint("serving")
	meta.SetStatusCondition(&serving.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Serving", ObservedGeneration: 1})
	verified := metav1.NewTime(now.Add(-3 * time.Second))
	serving.Status.VerifiedAt = &verified
	pending := reachabilityEndpoint("pending")
	meta.SetStatusCondition(&pending.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "Unreachable", ObservedGeneration: 1})

	if err := service.demandReachable(ctx, serving, now); err != nil {
		t.Fatalf("serving gateway dropped while the new process's first check runs: %v", err)
	}
	if err := service.demandReachable(ctx, pending, now); err == nil {
		t.Fatal("not-Ready reservation reachable without a passed check")
	}
	if err := service.demandReachable(ctx, serving, verified.Add(demandUnreachableGrace-time.Second)); err != nil {
		t.Fatalf("serving gateway dropped inside the grace period: %v", err)
	}
	if err := service.demandReachable(ctx, serving, verified.Add(demandUnreachableGrace)); err == nil {
		t.Fatal("gateway kept reachable past the grace period with no passed check")
	}
}

// TestDemandReachabilityNewRevisionFailsClosed requires a new passed check
// after the certificate changes; the previous revision's pass does not carry.
func TestDemandReachabilityNewRevisionFailsClosed(t *testing.T) {
	var fail error
	service := &Service{CheckReachability: func(context.Context, string, string, connect.EndpointAddresses) error { return fail }, RunReachabilityCheck: func(check func()) { check() }}
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	endpoint := reachabilityEndpoint("rotating")
	if err := service.demandReachable(ctx, endpoint, now); err != nil {
		t.Fatalf("first passed check: %v", err)
	}
	fail = errors.New("certificate revision differs")
	endpoint.Status.Revision, endpoint.Status.CertificateRevision = 2, "leaf-next"
	if err := service.demandReachable(ctx, endpoint, now.Add(time.Second)); err == nil {
		t.Fatal("new revision reachable on the previous revision's pass")
	}
}
