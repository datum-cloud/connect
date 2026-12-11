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
	driver := &KubernetesDriver{Cells: map[string]client.Client{assignment.Cell: cell}, RuntimeNamespace: namespace, Now: now}
	endpoint := &connect.ConnectEndpoint{Spec: connect.ConnectEndpointSpec{Assignment: assignment}}
	listener, err := driver.listener(ctx, endpoint)
	if err != nil {
		return ListenerObservation{}, err
	}
	err = driver.verifyBackends(ctx, endpoint, listener, true, func(instance *unstructured.Unstructured, lease *coordinationv1.Lease, at time.Time) (time.Time, error) {
		renewed := lease.Spec.RenewTime.Time
		if !renewed.After(instance.GetCreationTimestamp().Time) || at.Sub(renewed) > time.Minute {
			return time.Time{}, fmt.Errorf("stale capacity lease")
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
