package endpoints

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// syncingSource is a source that reports sync once synced is closed.
type syncingSource struct{ synced chan struct{} }

func (syncingSource) Start(context.Context, workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
	return nil
}

func (s syncingSource) WaitForSync(ctx context.Context) error {
	select {
	case <-s.synced:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func unsyncedSources(t *testing.T) float64 {
	t.Helper()
	var metric dto.Metric
	if err := endpointSourcesUnsynced.Write(&metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetGauge().GetValue()
}

// A watch that has not synced counts in connect_endpoint_sources_unsynced
// until it syncs, so a missing RBAC rule or CRD is visible to an alert.
func TestLenientSourceCountsUntilSynced(t *testing.T) {
	before := unsyncedSources(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stuck, synced := syncingSource{synced: make(chan struct{})}, syncingSource{synced: make(chan struct{})}
	for _, s := range []syncingSource{stuck, synced} {
		if err := (lenient{s}).Start(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := unsyncedSources(t) - before; got != 2 {
		t.Fatalf("unsynced sources after start = %v, want 2", got)
	}
	close(synced.synced)
	deadline := time.Now().Add(5 * time.Second)
	for unsyncedSources(t)-before != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("unsynced sources after one synced = %v, want 1", unsyncedSources(t)-before)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	time.Sleep(10 * time.Millisecond)
	if got := unsyncedSources(t) - before; got != 1 {
		t.Fatalf("a source that never synced stopped counting on shutdown: %v", got)
	}
}

// Waiting for the certificate service to publish its challenge record is a
// wait, not a failure, so it is rechecked without backoff and not counted in
// the failure metric.
func TestCertificateChallengeWaitIsAWait(t *testing.T) {
	endpoint := endpointFixture()
	endpoint.Status.CertificateRef.Name = endpoint.Name
	driver := KubernetesDriver{Project: resourceClient(t, endpoint)}
	_, err := driver.Certificate(context.Background(), endpoint)
	if err == nil || !strings.Contains(err.Error(), "challenge CNAME") {
		t.Fatalf("new certificate request: got %v, want the challenge wait", err)
	}
	if !isWaiting(err) || !isWaiting(fmt.Errorf("CertificatePending: %w", err)) {
		t.Fatalf("challenge wait %v is classed as a failure", err)
	}
	if isWaiting(errors.New("invalid challenge record")) {
		t.Fatal("a real failure is classed as a wait")
	}
}
