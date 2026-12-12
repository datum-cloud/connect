package endpoints

import (
	"context"
	"errors"
	"testing"

	dto "github.com/prometheus/client_model/go"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// A Sweep that cannot list endpoints keeps the last unscheduled count, so an
// alert on stuck requests does not clear during an API outage.
func TestSweepKeepsUnscheduledCountWhenListFails(t *testing.T) {
	project := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
		return errors.New("list unavailable")
	}}).Build()
	service := &Service{Demand: &KubernetesDriver{}, Reconciler: &Reconciler{Project: project}}
	requestsUnscheduled.Set(3)
	t.Cleanup(func() { requestsUnscheduled.Set(0) })
	if err := service.Sweep(context.Background()); err == nil {
		t.Fatal("Sweep succeeded with a failing list")
	}
	var metric dto.Metric
	if err := requestsUnscheduled.Write(&metric); err != nil {
		t.Fatal(err)
	}
	if got := metric.GetGauge().GetValue(); got != 3 {
		t.Fatalf("unscheduled requests after a failed list = %v, want 3", got)
	}
}
