package endpoints

import (
	"context"
	"fmt"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	coordinationv1 "k8s.io/api/coordination/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ObserveCellCapacity verifies the shared backend independently of any tenant registration.
func ObserveCellCapacity(ctx context.Context, cell client.Client, namespace string, assignment connect.EndpointAssignment, now func() time.Time) (ListenerObservation, error) {
	return observeCellCapacity(ctx, cell, namespace, assignment, now, nil, nil)
}

// observeCellCapacity is ObserveCellCapacity telling awaiting which lease
// renewal it would need to accept the evidence it rejected as too early.
func observeCellCapacity(ctx context.Context, cell client.Client, namespace string, assignment connect.EndpointAssignment, now func() time.Time, awaiting func(string, time.Time), wakeAt func(time.Time)) (ListenerObservation, error) {
	driver := &KubernetesDriver{Cells: map[string]client.Client{assignment.Cell: cell}, RuntimeNamespace: namespace, Now: now, TrustReportedState: true, Awaiting: awaiting, AwaitingRenewal: awaiting, WakeAt: wakeAt}
	endpoint := &connect.ConnectEndpoint{Spec: connect.ConnectEndpointSpec{Assignment: assignment}}
	listener, err := driver.listener(ctx, endpoint)
	if err != nil {
		return ListenerObservation{}, err
	}
	err = driver.verifyBackends(ctx, endpoint, listener, true, func(instance *unstructured.Unstructured, lease *coordinationv1.Lease, at time.Time) (time.Time, error) {
		renewed := lease.Spec.RenewTime.Time
		// A renewal before the instance existed belongs to an earlier
		// incarnation. How long ago it was is not judged: the cell's control
		// plane is trusted, and a lease it released or replaced is a change.
		if !renewed.After(instance.GetCreationTimestamp().Time) {
			if awaiting != nil {
				awaiting(instance.GetName(), instance.GetCreationTimestamp().Time)
			}
			return time.Time{}, fmt.Errorf("capacity lease predates its instance")
		}
		return renewed, nil
	})
	if err != nil {
		return ListenerObservation{}, err
	}
	if listener.GetResourceVersion() == "" {
		return ListenerObservation{}, fmt.Errorf("missing listener resource version")
	}
	return ListenerObservation{UID: string(listener.GetUID()), Generation: listener.GetGeneration(), ResourceVersion: listener.GetResourceVersion()}, nil
}
