package endpoints

import (
	"context"
	"errors"
	"maps"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func releaseFixture(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithInterceptorFuncs(funcs).Build()
}

func releaseEndpoint(name, project, lifecycle, scope string) *connect.ConnectEndpoint {
	return &connect.ConnectEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "service", Annotations: map[string]string{allocationScopeAnnotation: scope}},
		Spec:       connect.ConnectEndpointSpec{CustomerProject: project, Lifecycle: lifecycle},
	}
}

// releaseLifecycles maps each endpoint's name to its lifecycle.
func releaseLifecycles(t *testing.T, project client.Client) map[string]string {
	t.Helper()
	var endpoints connect.ConnectEndpointList
	if err := project.List(context.Background(), &endpoints); err != nil {
		t.Fatal(err)
	}
	lifecycles := map[string]string{}
	for _, endpoint := range endpoints.Items {
		lifecycles[endpoint.Name] = endpoint.Spec.Lifecycle
	}
	return lifecycles
}

// Release moves the Active endpoints of a released project, in the scope of
// the controller's mode, to Deleting. The endpoint controller then drains
// them. Release leaves every other endpoint as it is, and a second run
// writes nothing.
func TestReleaseMovesTheProjectEndpointsToDeleting(t *testing.T) {
	ctx := context.Background()
	for _, demand := range []bool{false, true} {
		scope, otherScope := locationScope, demandScope
		if demand {
			scope, otherScope = demandScope, locationScope
		}
		updates := 0
		project := releaseFixture(t, interceptor.Funcs{Update: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			updates++
			return target.Update(ctx, obj, opts...)
		}},
			releaseEndpoint("a-active", "project-a", "Active", scope),
			releaseEndpoint("a-deleting", "project-a", "Deleting", scope),
			releaseEndpoint("a-retired", "project-a", "Retired", scope),
			releaseEndpoint("a-other-scope", "project-a", "Active", otherScope),
			releaseEndpoint("b-active", "project-b", "Active", scope),
		)
		release := &Release{Project: project, Namespace: "service", Demand: demand}
		if err := release.TeardownConsumer(ctx, "project-a", nil, nil); err != nil {
			t.Fatalf("demand=%v: %v", demand, err)
		}
		want := map[string]string{"a-active": "Deleting", "a-deleting": "Deleting", "a-retired": "Retired", "a-other-scope": "Active", "b-active": "Active"}
		if got := releaseLifecycles(t, project); !maps.Equal(got, want) || updates != 1 {
			t.Fatalf("demand=%v: lifecycles=%v after %d updates, want %v after 1", demand, got, updates, want)
		}
		if err := release.TeardownConsumer(ctx, "project-a", nil, nil); err != nil || updates != 1 {
			t.Fatalf("demand=%v: second release made %d updates in all, err=%v; want no new update", demand, updates, err)
		}
	}
}

// A failed read or write of the endpoints fails the teardown, so the consumer
// provider retries it. Release stops at the first failed write; the retry
// finds the endpoints that are still Active and moves them.
func TestReleaseReturnsTheFirstError(t *testing.T) {
	ctx := context.Background()
	lost := errors.New("service project unavailable")
	for _, step := range []string{"list", "update"} {
		store := &failingStore{step: step, err: lost, failing: true}
		project := releaseFixture(t, store.funcs(), releaseEndpoint("a-first", "project-a", "Active", locationScope), releaseEndpoint("a-second", "project-a", "Active", locationScope))
		release := &Release{Project: project, Namespace: "service"}
		want := map[string]int{"list": 0, "update": 1}[step]
		if err := release.TeardownConsumer(ctx, "project-a", nil, nil); !errors.Is(err, lost) || store.updates != want {
			t.Fatalf("failed %s: error=%v after %d updates, want %v after %d", step, err, store.updates, lost, want)
		}
		store.failing = false
		if err := release.TeardownConsumer(ctx, "project-a", nil, nil); err != nil {
			t.Fatalf("retry after a failed %s: %v", step, err)
		}
		if got, want := releaseLifecycles(t, project), map[string]string{"a-first": "Deleting", "a-second": "Deleting"}; !maps.Equal(got, want) {
			t.Fatalf("retry after a failed %s: lifecycles=%v, want %v", step, got, want)
		}
	}
}

// failingStore fails its step, "list" or "update", with err while failing is
// true. It counts the updates.
type failingStore struct {
	step    string
	err     error
	failing bool
	updates int
}

func (store *failingStore) funcs() interceptor.Funcs {
	return interceptor.Funcs{
		List: func(ctx context.Context, target client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if store.failing && store.step == "list" {
				return store.err
			}
			return target.List(ctx, list, opts...)
		},
		Update: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			store.updates++
			if store.failing && store.step == "update" {
				return store.err
			}
			return target.Update(ctx, obj, opts...)
		},
	}
}
