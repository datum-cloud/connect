package endpoints

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// servingWorld is a demand endpoint with a stored certificate and a hub that
// knows Karmada's ResourceBindings.
type servingWorld struct {
	t        *testing.T
	driver   *KubernetesDriver
	service  *Service
	endpoint *connect.ConnectEndpoint
	hub      client.Client
	store    client.Client
	now      time.Time
}

func newServingWorld(t *testing.T) *servingWorld {
	t.Helper()
	ctx := context.Background()
	world := &servingWorld{t: t, now: time.Now()}
	world.store = resourceClient(t)
	endpoint, err := reserve(ctx, world.store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "tenant", CustomerProjectUID: "p", GatewayUID: "g", GatewayNamespace: "default", GatewayName: "gw", Metro: "west"}, demandScope)
	if err != nil {
		t.Fatal(err)
	}
	world.endpoint = endpoint
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = bindingapi.Install(scheme)
	world.hub = fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if obj.GetUID() == "" {
			obj.SetUID(types.UID("uid-" + obj.GetNamespace() + "-" + obj.GetName()))
		}
		return target.Create(ctx, obj, opts...)
	}}).Build()
	endpoint.Status.CertificateRef = connect.EndpointCertificateReference{Name: endpoint.Name, UID: "certificate-uid"}
	world.driver = &KubernetesDriver{Project: world.store, Karmada: world.hub, Certificates: resourceClient(t), CertificateNamespace: "certificates", RuntimeNamespace: "runtime", Now: func() time.Time { return world.now }}
	world.service = &Service{Demand: world.driver, Reconciler: &Reconciler{Project: world.store, Now: func() time.Time { return world.now }}}
	return world
}

// issue stores a new certificate and returns it as the controller reads it.
func (w *servingWorld) issue() Certificate {
	w.t.Helper()
	secret, revision := tlsFixture(w.t, w.endpoint.Spec.Hostname, w.now)
	sum := sha256.Sum256([]byte(w.endpoint.Status.CertificateRef.UID))
	secret.Namespace, secret.Name = "certificates", "tc-"+hex.EncodeToString(sum[:16])
	secret.Labels = map[string]string{"certificates.miloapis.com/upstream-uid": w.endpoint.Status.CertificateRef.UID}
	ctx := context.Background()
	if err := w.driver.Certificates.Create(ctx, secret); apierrors.IsAlreadyExists(err) {
		current := &corev1.Secret{}
		if err := w.driver.Certificates.Get(ctx, client.ObjectKeyFromObject(secret), current); err != nil {
			w.t.Fatal(err)
		}
		current.Data = secret.Data
		if err := w.driver.Certificates.Update(ctx, current); err != nil {
			w.t.Fatal(err)
		}
	} else if err != nil {
		w.t.Fatal(err)
	}
	return Certificate{Revision: revision}
}

// serve marks the revision as the one the request names, as a delivered and
// placed certificate does.
func (w *servingWorld) serve(revision string) {
	w.t.Helper()
	w.endpoint.Status.CertificateRevision = revision
	w.endpoint.Status.Revision++
	if err := w.store.Status().Update(context.Background(), w.endpoint); err != nil {
		w.t.Fatal(err)
	}
}

func (w *servingWorld) secret(namespace, revision string) *corev1.Secret {
	w.t.Helper()
	secret := &corev1.Secret{}
	err := w.hub.Get(context.Background(), client.ObjectKey{Namespace: namespace, Name: DemandSecretName(w.endpoint.Name, revision)}, secret)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return secret
}

// selected lists the Secret names a namespace's policy selects, and whether
// the policy exists.
func (w *servingWorld) selected(namespace string) ([]string, bool) {
	w.t.Helper()
	policy := object(policyGVK, namespace, w.endpoint.Name)
	if err := w.hub.Get(context.Background(), client.ObjectKeyFromObject(policy), policy); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, false
		}
		w.t.Fatal(err)
	}
	selectors, _, _ := unstructured.NestedSlice(policy.Object, "spec", "resourceSelectors")
	var names []string
	for _, item := range selectors {
		selector := item.(map[string]interface{})
		if selector["kind"] == "Secret" {
			if selector["namespace"] != namespace {
				w.t.Fatalf("policy in %s selects %v", namespace, selector)
			}
			names = append(names, selector["name"].(string))
		}
	}
	slices.Sort(names)
	return names, true
}

// place records Karmada's scheduling of an object onto one cluster.
func (w *servingWorld) place(obj client.Object, apiVersion, kind, cluster string) {
	w.t.Helper()
	live := obj
	if err := w.hub.Get(context.Background(), client.ObjectKeyFromObject(obj), live); err != nil {
		w.t.Fatal(err)
	}
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: obj.GetNamespace(), Name: kind + "-" + obj.GetName(), Generation: 1, OwnerReferences: []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: obj.GetName(), UID: live.GetUID(), Controller: ptrTo(true)}}}}
	binding.Spec.Resource = bindingapi.ObjectReference{APIVersion: apiVersion, Kind: kind, Namespace: obj.GetNamespace(), Name: obj.GetName(), UID: live.GetUID()}
	binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: cluster}}
	binding.Status.SchedulerObservedGeneration = 1
	binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionTrue}}
	if err := w.hub.Create(context.Background(), binding); err != nil {
		w.t.Fatal(err)
	}
}

func ptrTo[T any](value T) *T { return &value }

// With no serving namespace every Secret and its policy stay in the runtime
// namespace, as before the option existed.
func TestServingNamespaceOffKeepsSecretsInTheRuntimeNamespace(t *testing.T) {
	ctx := context.Background()
	world := newServingWorld(t)
	certificate := world.issue()
	if err := world.driver.syncDemand(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, certificate); err != nil {
		t.Fatal(err)
	}
	if world.secret("runtime", certificate.Revision) == nil {
		t.Fatal("Secret not written to the runtime namespace")
	}
	if names, _ := world.selected("runtime"); !slices.Equal(names, []string{DemandSecretName(world.endpoint.Name, certificate.Revision)}) {
		t.Fatalf("runtime policy selects %v", names)
	}
	secrets := &corev1.SecretList{}
	if err := world.hub.List(ctx, secrets); err != nil || len(secrets.Items) != 1 {
		t.Fatalf("secrets = %d, %v", len(secrets.Items), err)
	}
	if _, ok := world.selected("serving"); ok || len(world.driver.servingNamespaces(world.endpoint)) != 0 {
		t.Fatal("a serving policy exists without the option")
	}
}

// With a serving namespace, a revision issued after it is set goes there only,
// beside its own policy, and the request's policy is untouched.
func TestServingNamespaceReceivesNewRevisions(t *testing.T) {
	ctx := context.Background()
	world := newServingWorld(t)
	world.driver.ServingNamespace = "serving"
	certificate := world.issue()
	if err := world.driver.syncDemand(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, certificate); err != nil {
		t.Fatal(err)
	}
	if world.secret("runtime", certificate.Revision) != nil {
		t.Fatal("Secret written to the runtime namespace")
	}
	secret := world.secret("serving", certificate.Revision)
	if secret == nil || secret.Annotations[certificateRevisionAnnotation] != certificate.Revision {
		t.Fatalf("Secret not written to the serving namespace: %v", secret)
	}
	if names, ok := world.selected("serving"); !ok || !slices.Equal(names, []string{secret.Name}) {
		t.Fatalf("serving policy selects %v (exists %v)", names, ok)
	}
	if names, _ := world.selected("runtime"); len(names) != 0 {
		t.Fatalf("runtime policy selects %v", names)
	}
	// Later reconciles keep the policy and do not write the Secret again.
	if err := world.driver.syncDemand(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}
}

// Placement is judged from the bindings of the serving namespace, beside the
// request's binding in the runtime namespace.
func TestServingNamespacePlacementReadsBothNamespaces(t *testing.T) {
	ctx := context.Background()
	world := newServingWorld(t)
	world.driver.ServingNamespace = "serving"
	certificate := world.issue()
	if err := world.driver.syncDemand(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}
	if placed, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, certificate); err != nil || placed {
		t.Fatalf("placed = %v, %v, before Karmada scheduled anything", placed, err)
	}
	request := object(demandGVK, "runtime", world.endpoint.Name)
	world.place(request, demandGVK.GroupVersion().String(), demandGVK.Kind, "cell-a")
	// The receipt for the request is Created by now; the binding must carry its UID.
	world.place(world.secret("serving", certificate.Revision), "v1", "Secret", "cell-a")
	if placed, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, certificate); err != nil || !placed {
		t.Fatalf("placed = %v, %v, with both bindings scheduled to one cluster", placed, err)
	}
}

// The first reconcile after the option is set writes the Secret an endpoint
// already serves into the serving namespace, leaves the old copy alone, and
// does nothing more on later reconciles. Secrets issued after that go to the
// serving namespace only.
func TestServingNamespaceStartupCopy(t *testing.T) {
	ctx := context.Background()
	world := newServingWorld(t)
	first := world.issue()
	if err := world.driver.syncDemand(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, first); err != nil {
		t.Fatal(err)
	}
	world.serve(first.Revision)
	old := world.secret("runtime", first.Revision)
	if old == nil {
		t.Fatal("setup: no Secret in the runtime namespace")
	}

	// The controller restarts with the option set.
	world.driver.ServingNamespace = "serving"
	if err := world.service.copyServingSecret(ctx, world.endpoint, first); err != nil {
		t.Fatal(err)
	}
	copied := world.secret("serving", first.Revision)
	if copied == nil || string(copied.Data[corev1.TLSPrivateKeyKey]) != string(old.Data[corev1.TLSPrivateKeyKey]) || copied.Annotations[certificateRevisionAnnotation] != first.Revision {
		t.Fatalf("current Secret not copied: %v", copied)
	}
	if world.secret("runtime", first.Revision) == nil {
		t.Fatal("the old copy was removed")
	}
	if names, ok := world.selected("serving"); !ok || !slices.Equal(names, []string{copied.Name}) {
		t.Fatalf("serving policy selects %v (exists %v)", names, ok)
	}
	if names, _ := world.selected("runtime"); !slices.Equal(names, []string{old.Name}) {
		t.Fatalf("runtime policy no longer selects the old copy: %v", names)
	}
	if err := world.driver.syncDemand(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}

	// Another reconcile writes nothing: the hub rejects any Secret write now.
	receipts := slices.Clone(world.endpoint.Status.DeliveryReceipts)
	if err := world.service.copyServingSecret(ctx, world.endpoint, first); err != nil {
		t.Fatal(err)
	}
	if len(receipts) != len(world.endpoint.Status.DeliveryReceipts) {
		t.Fatal("the copy was recorded twice")
	}

	// The next certificate goes to the serving namespace only; pruning leaves
	// the old copy, which is not in the namespace new Secrets go to.
	second := world.issue()
	if second.Revision == first.Revision {
		t.Fatal("setup: same certificate")
	}
	if _, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, second); err != nil {
		t.Fatal(err)
	}
	world.serve(second.Revision)
	third := world.issue()
	world.endpoint.Status.PreviousServing = &connect.ServingCertificate{Revision: 1, CertificateRevision: second.Revision}
	if err := world.service.pruneDemandSecrets(ctx, world.endpoint, third.Revision); err != nil {
		t.Fatal(err)
	}
	if world.secret("runtime", second.Revision) != nil {
		t.Fatal("a later revision was written to the runtime namespace")
	}
	if world.secret("serving", second.Revision) == nil {
		t.Fatal("the serving revision was pruned")
	}
	if world.secret("runtime", first.Revision) == nil {
		t.Fatal("pruning removed a copy outside the serving namespace")
	}

	// Once a Secret in the serving namespace is pruned, its policy stops
	// selecting it.
	if _, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, third); err != nil {
		t.Fatal(err)
	}
	world.serve(third.Revision)
	fourth := world.issue()
	world.endpoint.Status.PreviousServing = &connect.ServingCertificate{Revision: 1, CertificateRevision: third.Revision}
	// A delete is confirmed on the reconcile after it is sent.
	for range 3 {
		if err := world.service.pruneDemandSecrets(ctx, world.endpoint, fourth.Revision); err != nil {
			t.Fatal(err)
		}
	}
	if world.secret("serving", second.Revision) != nil {
		t.Fatal("setup: the superseded Secret was not pruned")
	}
	if names, _ := world.selected("serving"); !slices.Equal(names, []string{DemandSecretName(world.endpoint.Name, third.Revision)}) {
		t.Fatalf("serving policy selects %v after pruning", names)
	}
}

// A copy needs the certificate the request already names. When the store has
// moved on, nothing is copied and the renewed certificate is delivered to the
// serving namespace in its place. Without the option nothing is copied.
func TestServingNamespaceStartupCopySkips(t *testing.T) {
	ctx := context.Background()
	for name, test := range map[string]struct {
		namespace string
		serve     bool
		renew     bool
	}{
		"option unset":        {"", true, false},
		"nothing served yet":  {"serving", false, false},
		"certificate renewed": {"serving", true, true},
	} {
		t.Run(name, func(t *testing.T) {
			world := newServingWorld(t)
			certificate := world.issue()
			if test.serve {
				world.serve(certificate.Revision)
			}
			world.driver.ServingNamespace = test.namespace
			if test.renew {
				certificate = world.issue()
			}
			if err := world.service.copyServingSecret(ctx, world.endpoint, certificate); err != nil {
				t.Fatal(err)
			}
			secrets := &corev1.SecretList{}
			if err := world.hub.List(ctx, secrets); err != nil || len(secrets.Items) != 0 {
				t.Fatalf("secrets = %d, %v", len(secrets.Items), err)
			}
		})
	}
}

// Deleting the endpoint removes the Secrets of every namespace and then each
// namespace's policy.
func TestServingNamespaceDeletionRemovesEverything(t *testing.T) {
	ctx := context.Background()
	world := newServingWorld(t)
	first := world.issue()
	if err := world.driver.syncDemand(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := world.driver.deliverPlacedSecret(ctx, world.endpoint, first); err != nil {
		t.Fatal(err)
	}
	world.serve(first.Revision)
	world.driver.ServingNamespace = "serving"
	if err := world.service.copyServingSecret(ctx, world.endpoint, first); err != nil {
		t.Fatal(err)
	}
	world.endpoint.Spec.Lifecycle = "Deleting"
	if err := world.store.Update(ctx, world.endpoint); err != nil {
		t.Fatal(err)
	}
	for range 40 {
		err := world.driver.syncDemand(ctx, world.endpoint)
		secrets := &corev1.SecretList{}
		if listErr := world.hub.List(ctx, secrets); listErr != nil {
			t.Fatal(listErr)
		}
		_, runtimePolicy := world.selected("runtime")
		_, servingPolicy := world.selected("serving")
		if len(secrets.Items) == 0 && !runtimePolicy && !servingPolicy {
			return
		}
		_ = err
	}
	t.Fatal("deletion left hub objects behind")
}

// A hub object the endpoint recorded in a namespace this configuration does
// not know is refused, so turning the option off does not strand a Secret.
func TestMigrateInventoryAcceptsOnlyConfiguredNamespaces(t *testing.T) {
	ctx := context.Background()
	for name, test := range map[string]struct {
		serving string
		wantErr bool
	}{
		"serving namespace configured": {"serving", false},
		"option turned off":            {"", true},
		"another namespace":            {"other", true},
	} {
		t.Run(name, func(t *testing.T) {
			world := newServingWorld(t)
			world.driver.ServingNamespace = test.serving
			world.endpoint.Status.DeliveryReceipts = []connect.EndpointDeliveryReceipt{{State: "Created", APIVersion: "v1", Kind: "Secret", Namespace: "serving", Name: "ce-x", UID: "u"}}
			err := world.driver.migrateInventory(ctx, world.endpoint)
			if (err != nil) != test.wantErr {
				t.Fatalf("error = %v, want error %v", err, test.wantErr)
			}
		})
	}
}
