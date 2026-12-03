package endpoints

import (
	"context"
	"fmt"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type WithdrawalObservation struct {
	Hostname     string
	Absent       bool
	AbsenceEpoch string
	MaxServedTTL time.Duration
	ObservedAt   time.Time
}

func (r *Reconciler) dnsDrained(ctx context.Context, endpoint *connect.ConnectEndpoint) (bool, error) {
	status := &endpoint.Status
	invalidate := func(err error) (bool, error) {
		if status.WithdrawnAt != nil || status.DNSDrainUntil != nil || status.DNSAbsenceEpoch != "" {
			status.WithdrawnAt, status.DNSDrainUntil, status.DNSAbsenceEpoch = nil, nil, ""
			if updateErr := r.Project.Status().Update(ctx, endpoint); updateErr != nil {
				return false, updateErr
			}
		}
		return false, err
	}
	if err := r.Driver.Route(ctx, endpoint, false); err != nil {
		return invalidate(err)
	}
	if r.ObserveWithdrawal == nil {
		return invalidate(fmt.Errorf("authoritative DNS withdrawal evidence unavailable"))
	}
	obs, err := r.ObserveWithdrawal(ctx, endpoint)
	if err != nil {
		return invalidate(err)
	}
	now := r.Now()
	if !obs.Absent || obs.Hostname == "" || obs.Hostname != endpoint.Spec.Hostname || obs.AbsenceEpoch == "" || obs.MaxServedTTL <= 0 || obs.ObservedAt.IsZero() || obs.ObservedAt.After(now) || now.Sub(obs.ObservedAt) > 10*time.Second {
		return invalidate(fmt.Errorf("authoritative DNS absence, served TTL, or fresh observation missing"))
	}
	ttl := max(obs.MaxServedTTL, r.DNSDrain)
	fresh := status.WithdrawnAt == nil || status.DNSDrainUntil == nil || status.DNSAbsenceEpoch != obs.AbsenceEpoch || obs.ObservedAt.Before(status.WithdrawnAt.Time)
	if fresh {
		started := metav1.NewTime(now.UTC().Truncate(time.Second))
		status.WithdrawnAt, status.DNSAbsenceEpoch = &started, obs.AbsenceEpoch
	}
	// Kubernetes metav1.Time serializes whole seconds. Round conservatively.
	deadline := status.WithdrawnAt.Add(time.Second).Add(ttl).Add(time.Second - time.Nanosecond).Truncate(time.Second)
	if fresh || status.DNSDrainUntil.Before(&metav1.Time{Time: deadline}) {
		until := metav1.NewTime(deadline)
		status.DNSDrainUntil = &until
		if status.CleanupStep == "Withdraw" {
			status.CleanupStep = "Drain"
		}
		return false, r.Project.Status().Update(ctx, endpoint)
	}
	return !obs.ObservedAt.Before(status.DNSDrainUntil.Time), nil
}
