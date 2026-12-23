package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

const (
	wiNamespaceUID = "6f1c2a8e-0000-4000-8000-000000000001"
	wiProjectUID   = "project-uid"
	wiHost         = "gw.example.com"
	wiMetro        = "location-a"
)

// unstructuredKinds registers kinds this package reads or writes without
// their Go types.
func unstructuredKinds(scheme *runtime.Scheme, gvks ...schema.GroupVersionKind) {
	for _, gvk := range gvks {
		scheme.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
		scheme.AddKnownTypeWithName(gvk.GroupVersion().WithKind(gvk.Kind+"List"), &unstructured.UnstructuredList{})
	}
}

// usableIssuer is a cluster's usable issuer, as its controller reports it.
func usableIssuer() *unstructured.Unstructured {
	issuer := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"oidc": map[string]any{
			"issuerUri": "https://oidc.eks.us-west-2.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
			"jwks":      map[string]any{"source": "Inline"}}},
		"status": map[string]any{
			"issuer": "https://oidc.eks.us-west-2.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
			"keySet": `{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",` +
				`"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","kid":"1"}]}`,
			"maxTokenLifetime":   "1h0m0s",
			"observedGeneration": int64(1),
			"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "reason": "KeySetVerified"}},
		},
	}}
	issuer.SetGroupVersionKind(workloadIdentityIssuerGVK)
	issuer.SetNamespace("default")
	issuer.SetName("idp")
	issuer.SetUID("issuer-uid")
	issuer.SetGeneration(1)
	return issuer
}

// acceptedNetworkRule is a network rule that admits, letting
// usableIssuer's workload app-1 join network "net".
func acceptedNetworkRule(t *testing.T) *unstructured.Unstructured {
	t.Helper()
	return networkRuleFor("network-uid")
}

// networkRuleFor is acceptedNetworkRule for the network whose UID is
// networkUID.
func networkRuleFor(networkUID string) *unstructured.Unstructured {
	rule := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
		"networkRef": map[string]any{"name": "net", "uid": networkUID},
		"issuerRef":  map[string]any{"name": "idp", "uid": "issuer-uid"},
		"claims":     []any{map[string]any{"path": "/sub", "operator": "In", "values": []any{"app-1"}}},
	}}}
	rule.SetGroupVersionKind(workloadidentity.NetworkRuleGVK)
	rule.SetNamespace("default")
	rule.SetName("join")
	rule.SetUID("rule-uid")
	rule.SetGeneration(1)
	return rule
}

// wiProjectObjects are one project's objects: a managed gateway on network
// "net" in namespace "default", placed in one metro, the network with its
// prefix, the namespace, a usable issuer and a network rule letting its
// workloads join "net". Their UIDs end in suffix, so two projects' differ.
func wiProjectObjects(t *testing.T, suffix string, change func(placement *connectv1alpha1.ConnectGatewayPlacement,
	network *unstructured.Unstructured)) []client.Object {
	t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "default",
		UID: types.UID("gw-uid" + suffix)}, Spec: connectv1alpha1.ConnectGatewaySpec{
		ContractVersion: managedGatewayContract, NetworkRef: "net"}}
	placement := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: "gw-" + wiMetro,
		Namespace: "default", Labels: map[string]string{"connect.datum.net/gateway": "gw"},
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway,
			connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))}},
		Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: wiMetro}}
	placement.Status.Metro, placement.Status.Hostname = wiMetro, wiHost
	if suffix != "" {
		placement.Status.Hostname = "b." + wiHost
	}
	meta.SetStatusCondition(&placement.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue,
		Reason: "Ready"})
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(networkGVK)
	network.SetNamespace("default")
	network.SetName("net")
	network.SetUID(types.UID("network-uid" + suffix))
	if err := unstructured.SetNestedField(network.Object, "2001:db8:1::/48", "status", "ipam", "ipv6Prefix"); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(placement, network)
	}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: types.UID(wiNamespaceUID + suffix)}}
	return []client.Object{gateway, placement, network, namespace, usableIssuer(),
		networkRuleFor("network-uid" + suffix)}
}

// wiProjectScheme knows what a project's control plane serves to the
// renderer.
func wiProjectScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := connectv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	unstructuredKinds(scheme, networkGVK, schema.GroupVersionKind{Group: "iam.miloapis.com",
		Version: "v1alpha1", Kind: "WorkloadIdentityIssuer"}, workloadidentity.NetworkRuleGVK, ipClaimGVK)
	return scheme
}

// byName lets a fake client list kind gvk with a field selector on
// metadata.name, as an API server does.
func byName(builder *fake.ClientBuilder, gvk schema.GroupVersionKind) *fake.ClientBuilder {
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(gvk)
	return builder.WithIndex(object, "metadata.name", func(o client.Object) []string { return []string{o.GetName()} })
}

// fakeIPAM binds address claims as the IPAM service does: at once, to a /96 no
// other claim holds or held.
type fakeIPAM struct {
	next int
	// made counts the claims ever made, whose UIDs all differ.
	made int
	// pending leaves new claims unbound; err answers every read and write of a
	// claim; block, when set, is what new claims are bound to.
	pending bool
	err     error
	block   string
	// lists, when set, answers every listing of claims.
	lists error
}

func (i *fakeIPAM) create(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
	claim, ok := obj.(*unstructured.Unstructured)
	if !ok || claim.GroupVersionKind() != ipClaimGVK {
		return c.Create(ctx, obj, opts...)
	}
	if i.err != nil {
		return i.err
	}
	i.made++
	claim.SetUID(types.UID(fmt.Sprintf("uid-%d", i.made)))
	if !i.pending {
		block := i.block
		if block == "" {
			i.next++
			block = fmt.Sprintf("2001:db8:1:10:0:%x::/96", i.next)
		}
		claim.Object["status"] = map[string]any{"phase": "Bound", "allocatedCIDR": block}
	}
	return c.Create(ctx, claim, opts...)
}

type wiFixture struct {
	t       *testing.T
	root    client.Client
	project client.Client
	service client.Client
	hub     client.Client
	// projects are the project clients the renderer reads, by name.
	projects map[string]client.Client
	renderer *WorkloadIdentityRenderer
	// ipam binds the projects' address claims.
	ipam *fakeIPAM
	// issuerLists, when set, is what the next lists of its issuers answer.
	issuerLists error
	// ruleLists, when set, is what listing project-a's rules answers.
	ruleLists error
	// networkReads and networkLists, when set, are what project-a's reads and
	// lists of networks answer, such as the generic 404 a stale REST mapping
	// gets; projectReads and projectLists are Milo's root's for Projects.
	networkReads, networkLists, projectReads, projectLists error
	// staleIssuerReads is how many of the next reads of project-a's issuers
	// answer with each issuer's status a generation behind; issuerReads
	// counts those reads.
	staleIssuerReads, issuerReads int
	// beforeIssuerRead, when set, runs once just before the next read of
	// project-a's issuers, as a change made between the renderer's reads.
	beforeIssuerRead func()
	// beforeStatusWrite, when set, runs before each write of a rule's status, as
	// a change that gets there first; an error it returns answers the write.
	beforeStatusWrite func(name string) error
	// hubLists and serviceLists, when set, are what listing the hub's objects
	// and the service project's endpoints answers.
	hubLists, serviceLists error
	// networkGets, networkListings and ruleGets count project-a's requests.
	networkGets, networkListings, ruleGets int
	// serviceListings counts the listings of every project's endpoints.
	serviceListings int
	// ruleWrites are the rules whose status was written, in order.
	ruleWrites []string
	// noWatch is whether the watch of the hub's objects isn't ready, and
	// watchLacks are the names it doesn't have yet.
	noWatch    bool
	watchLacks map[string]bool
	// hubListings counts the listings of all the hub's objects.
	hubListings int
	// pending is whether the last report on placements left one waiting.
	pending bool
	// clock is the renderer's time, which tests move.
	clock time.Time
}

// refuseStalePatch answers a patch pinned to a resourceVersion that isn't obj's
// any more as an API server does, which the fake client doesn't.
func refuseStalePatch(ctx context.Context, c client.Client, obj client.Object, patch client.Patch) error {
	data, err := patch.Data(obj)
	if err != nil {
		return err
	}
	var pinned struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(data, &pinned); err != nil {
		return err
	}
	current := unstructuredOf(obj.GetObjectKind().GroupVersionKind())
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), current); err != nil {
		return err
	}
	if v := pinned.Metadata.ResourceVersion; v != "" && v != current.GetResourceVersion() {
		return apierrors.NewConflict(schema.GroupResource{Resource: "networkaccessrules"}, obj.GetName(), errors.New("changed"))
	}
	return nil
}

// newWIFixture is one project with a managed gateway on network "net",
// placed in one metro with an active endpoint, a usable issuer, a network
// rule letting its workloads join "net", and a hub.
func newWIFixture(t *testing.T, change func(placement *connectv1alpha1.ConnectGatewayPlacement,
	network *unstructured.Unstructured)) *wiFixture {
	t.Helper()
	f := &wiFixture{t: t, ipam: &fakeIPAM{}}
	project := byName(byName(fake.NewClientBuilder().WithScheme(wiProjectScheme(t)), networkGVK), ipClaimGVK).
		WithStatusSubresource(unstructuredOf(workloadidentity.NetworkRuleGVK), &connectv1alpha1.ConnectGatewayPlacement{}).
		WithObjects(wiProjectObjects(t, "", change)...).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: f.ipam.create,
			SubResourcePatch: func(ctx context.Context, c client.Client, subResource string, obj client.Object,
				patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if f.beforeStatusWrite != nil && obj.GetObjectKind().GroupVersionKind() == workloadidentity.NetworkRuleGVK {
					if err := f.beforeStatusWrite(obj.GetName()); err != nil {
						return err
					}
				}
				if obj.GetObjectKind().GroupVersionKind() == workloadidentity.NetworkRuleGVK {
					if err := refuseStalePatch(ctx, c, obj, patch); err != nil {
						return err
					}
					f.ruleWrites = append(f.ruleWrites, obj.GetName())
				}
				return c.SubResource(subResource).Patch(ctx, obj, patch, opts...)
			},
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption) error {
				if f.ipam.err != nil && obj.GetObjectKind().GroupVersionKind() == ipClaimGVK {
					return f.ipam.err
				}
				switch obj.GetObjectKind().GroupVersionKind() {
				case workloadidentity.NetworkRuleGVK:
					f.ruleGets++
				case networkGVK:
					f.networkGets++
					if f.networkReads != nil {
						return f.networkReads
					}
				}
				return c.Get(ctx, key, obj, opts...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				switch kind := list.GetObjectKind().GroupVersionKind(); {
				case f.ipam.lists != nil && kind == ipClaimGVK.GroupVersion().WithKind("IPClaimList"):
					return f.ipam.lists
				case f.ruleLists != nil && kind == networkRuleListGVK:
					return f.ruleLists
				case kind == networkGVK.GroupVersion().WithKind("NetworkList"):
					f.networkListings++
					if f.networkLists != nil {
						return f.networkLists
					}
				case kind == workloadIdentityIssuerListGVK:
					if hook := f.beforeIssuerRead; hook != nil {
						f.beforeIssuerRead = nil
						hook()
					}
					if f.issuerLists != nil {
						return f.issuerLists
					}
					f.issuerReads++
					if err := c.List(ctx, list, opts...); err != nil || f.staleIssuerReads == 0 {
						return err
					}
					f.staleIssuerReads--
					for i := range list.(*unstructured.UnstructuredList).Items {
						item := &list.(*unstructured.UnstructuredList).Items[i]
						generation, _, _ := unstructured.NestedInt64(item.Object, "status", "observedGeneration")
						mustSetStatus(f.t, item, generation-1, "observedGeneration")
					}
					return nil
				}
				return c.List(ctx, list, opts...)
			}}).Build()

	serviceScheme := runtime.NewScheme()
	if err := connectv1alpha1.AddToScheme(serviceScheme); err != nil {
		t.Fatal(err)
	}
	endpoint := &connectv1alpha1.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{
		Name: endpoints.Name(wiProjectUID, "gw-uid", wiMetro), Namespace: "service"},
		Spec: connectv1alpha1.ConnectEndpointSpec{CustomerProjectUID: wiProjectUID, GatewayUID: "gw-uid",
			Metro: wiMetro, Hostname: wiHost, CustomerProject: "project-a", GatewayNamespace: "default",
			GatewayName: "gw", Lifecycle: "Active"}}
	service := fake.NewClientBuilder().WithScheme(serviceScheme).WithObjects(endpoint).WithInterceptorFuncs(
		interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
			opts ...client.ListOption) error {
			f.serviceListings++
			if f.serviceLists != nil {
				return f.serviceLists
			}
			return c.List(ctx, list, opts...)
		}}).Build()

	hubScheme := runtime.NewScheme()
	unstructuredKinds(hubScheme, workloadidentity.NetworkWorkloadIdentityGVK,
		schema.GroupVersionKind{Group: "policy.karmada.io", Version: "v1alpha1", Kind: "PropagationPolicy"},
		resourceBindingGVK)
	stored := byName(byName(fake.NewClientBuilder().WithScheme(hubScheme), resourceBindingGVK),
		workloadidentity.NetworkWorkloadIdentityGVK).Build()
	hub := interceptor.NewClient(stored, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			var options client.ListOptions
			options.ApplyOptions(opts)
			if options.FieldSelector == nil {
				f.hubListings++
			}
			if f.hubLists != nil {
				return f.hubLists
			}
			return c.List(ctx, list, opts...)
		}})
	// names is a watch that has every object on the hub but those it lacks.
	names := func(ctx context.Context, network workloadidentity.NetworkRef) ([]string, bool) {
		var list unstructured.UnstructuredList
		list.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK.GroupVersion().WithKind("NetworkWorkloadIdentityList"))
		if err := stored.List(ctx, &list); err != nil {
			t.Fatal(err)
		}
		var names []string
		for i := range list.Items {
			delivers, _, ok := workloadidentity.DeliveredNetwork(list.Items[i].GetAnnotations())
			if ok && delivers == network && !f.watchLacks[list.Items[i].GetName()] {
				names = append(names, list.Items[i].GetName())
			}
		}
		return names, !f.noWatch
	}
	rootScheme := runtime.NewScheme()
	unstructuredKinds(rootScheme, projectGVK)
	projectObject := &unstructured.Unstructured{}
	projectObject.SetGroupVersionKind(projectGVK)
	projectObject.SetName("project-a")
	root := byName(fake.NewClientBuilder().WithScheme(rootScheme), projectGVK).WithObjects(projectObject).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object,
				opts ...client.GetOption) error {
				if f.projectReads != nil {
					return f.projectReads
				}
				return c.Get(ctx, key, obj, opts...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if f.projectLists != nil {
					return f.projectLists
				}
				return c.List(ctx, list, opts...)
			}}).Build()
	f.clock = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return f.clock }
	f.root, f.project, f.service, f.hub = root, project, service, hub
	f.projects = map[string]client.Client{"project-a": project}
	f.renderer = &WorkloadIdentityRenderer{
		Root: root,
		ProjectClient: func(_ context.Context, name string) (client.Client, error) {
			if project, ok := f.projects[name]; ok {
				return project, nil
			}
			return nil, errors.New("no project " + name)
		},
		Service: &endpoints.Service{Reconciler: &endpoints.Reconciler{Project: service}, Namespace: "service"},
		Hub:     hub,
		Writer:  &workloadidentity.Writer{Hub: hub, Namespace: "masque-system", Provider: "masque", Now: now, Names: names},
		Now:     now,
	}
	return f
}

// addProject adds a second project, name, with the same namespace, network
// and metro as project-a's but its own UIDs, endpoint, Project in Milo's root
// and pool, and returns its client.
func (f *wiFixture) addProject(name string) client.Client {
	f.t.Helper()
	const suffix = "-b"
	project := byName(byName(fake.NewClientBuilder().WithScheme(wiProjectScheme(f.t)), networkGVK), ipClaimGVK).
		WithStatusSubresource(unstructuredOf(workloadidentity.NetworkRuleGVK), &connectv1alpha1.ConnectGatewayPlacement{}).
		WithObjects(wiProjectObjects(f.t, suffix, nil)...).
		WithInterceptorFuncs(interceptor.Funcs{Create: f.ipam.create}).Build()
	endpoint := &connectv1alpha1.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{
		Name: endpoints.Name(wiProjectUID+suffix, "gw-uid"+suffix, wiMetro), Namespace: "service"},
		Spec: connectv1alpha1.ConnectEndpointSpec{CustomerProjectUID: wiProjectUID + suffix, GatewayUID: "gw-uid" + suffix,
			Metro: wiMetro, Hostname: "b." + wiHost, CustomerProject: name, GatewayNamespace: "default",
			GatewayName: "gw", Lifecycle: "Active"}}
	projectObject := &unstructured.Unstructured{}
	projectObject.SetGroupVersionKind(projectGVK)
	projectObject.SetName(name)
	if err := f.service.Create(context.Background(), endpoint); err != nil {
		f.t.Fatal(err)
	}
	if err := f.root.Create(context.Background(), projectObject); err != nil {
		f.t.Fatal(err)
	}
	f.projects[name] = project
	return project
}

// delivered returns the hub's NetworkWorkloadIdentities.
func (f *wiFixture) delivered() []unstructured.Unstructured {
	f.t.Helper()
	if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); err != nil {
		f.t.Fatal(err)
	}
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK.GroupVersion().
		WithKind("NetworkWorkloadIdentityList"))
	if err := f.hub.List(context.Background(), &list, client.InNamespace("masque-system")); err != nil {
		f.t.Fatal(err)
	}
	return list.Items
}

func TestWorkloadIdentityRendererDeliversANetwork(t *testing.T) {
	items := newWIFixture(t, nil).delivered()
	if len(items) != 1 {
		t.Fatalf("%d objects on the hub, want 1", len(items))
	}
	u := items[0]
	if u.GetName() != workloadidentity.ObjectName("project-a", "default", "net", wiMetro) {
		t.Fatalf("name %s", u.GetName())
	}
	vpc, _, _ := unstructured.NestedStringMap(u.Object, "spec", "vpcRef")
	uid, _, _ := unstructured.NestedString(u.Object, "spec", "networkUID")
	if vpc["namespace"] != "ns-"+wiNamespaceUID || vpc["name"] != "net-"+wiMetro || uid != "network-uid" {
		t.Fatalf("vpcRef %v, networkUID %s", vpc, uid)
	}
	configuration, _, _ := unstructured.NestedString(u.Object, "spec", "configuration")
	if !strings.Contains(configuration, `"https://`+wiHost+`/projects/`+wiProjectUID+`"`) ||
		!strings.Contains(configuration, `"NetworkAccessRule/join/rule-uid"`) ||
		!strings.Contains(configuration, `"requiredClaims":{"sub":"app-1"}`) ||
		!strings.Contains(configuration, `"2001:db8:1::/48"`) {
		t.Fatalf("configuration %s", configuration)
	}
}

// configurationOf returns a delivered object's configuration.
func configurationOf(u unstructured.Unstructured) string {
	configuration, _, _ := unstructured.NestedString(u.Object, "spec", "configuration")
	return configuration
}

// A network no rule names admits no one: its issuers aren't listed, so its
// sessions end, though the project registered them. One that never admitted
// anyone is left alone.
func TestWorkloadIdentityRendererAdmitsNoOneWithoutARule(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	if err := f.project.Delete(context.Background(), acceptedNetworkRule(t)); err != nil {
		t.Fatal(err)
	}
	items := f.delivered()
	if len(items) != 1 || !strings.Contains(configurationOf(items[0]), `"issuers":[]`) ||
		!strings.Contains(configurationOf(items[0]), `"rules":[]`) {
		t.Fatalf("delivered %d objects; a network without a rule must list no issuer", len(items))
	}
}

func TestWorkloadIdentityRendererSkipsAPlacementNotReady(t *testing.T) {
	f := newWIFixture(t, func(placement *connectv1alpha1.ConnectGatewayPlacement, _ *unstructured.Unstructured) {
		meta.SetStatusCondition(&placement.Status.Conditions, metav1.Condition{Type: "Ready",
			Status: metav1.ConditionFalse, Reason: "Pending"})
	})
	if items := f.delivered(); len(items) != 0 {
		t.Fatalf("%d objects delivered for a placement not ready", len(items))
	}
}

func TestWorkloadIdentityRendererWaitsForTheNetworksPrefix(t *testing.T) {
	f := newWIFixture(t, func(_ *connectv1alpha1.ConnectGatewayPlacement, network *unstructured.Unstructured) {
		unstructured.RemoveNestedField(network.Object, "status")
	})
	if items := f.delivered(); len(items) != 0 {
		t.Fatalf("%d objects delivered for a network with no prefix", len(items))
	}
}

func TestWorkloadIdentityRendererRendersNoIssuerForASuspendedProject(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	project := &unstructured.Unstructured{}
	project.SetGroupVersionKind(projectGVK)
	if err := f.root.Get(context.Background(), client.ObjectKey{Name: "project-a"}, project); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedSlice(project.Object, []any{map[string]any{"type": "Suspended", "status": "True"}},
		"status", "conditions"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Update(context.Background(), project); err != nil {
		t.Fatal(err)
	}
	items := f.delivered()
	if len(items) != 1 {
		t.Fatalf("%d objects, want 1", len(items))
	}
	if configuration, _, _ := unstructured.NestedString(items[0].Object, "spec", "configuration"); !strings.Contains(
		configuration, `"issuers":[]`) {
		t.Fatalf("a suspended project's configuration lists issuers: %s", configuration)
	}
}

// enabled reports whether the hub's object name delivers its network.
func (f *wiFixture) enabled(name string) bool {
	f.t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK)
	if err := f.hub.Get(context.Background(), client.ObjectKey{Namespace: "masque-system", Name: name}, u); err != nil {
		f.t.Fatal(err)
	}
	on, _, _ := unstructured.NestedBool(u.Object, "spec", "enabled")
	return on
}

// sweep runs the renderer's sweep at the fixture's clock.
func (f *wiFixture) sweep() {
	f.t.Helper()
	if err := f.renderer.Sweep(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

// setPlacementReady sets the gateway's placement Ready or not.
func (f *wiFixture) setPlacementReady(ready bool) {
	f.t.Helper()
	placement := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "gw-" + wiMetro},
		placement); err != nil {
		f.t.Fatal(err)
	}
	status := metav1.ConditionFalse
	if ready {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&placement.Status.Conditions, metav1.Condition{Type: "Ready", Status: status,
		Reason: "Test"})
	if err := f.project.Status().Update(context.Background(), placement); err != nil {
		f.t.Fatal(err)
	}
}

// A network no gateway serves any more is revoked once that has lasted two
// minutes, not at the first pass that finds it so.
func TestWorkloadIdentityRendererSweepsWhatIsNoLongerServed(t *testing.T) {
	f := newWIFixture(t, nil)
	name := f.delivered()[0].GetName()
	if f.sweep(); !f.enabled(name) {
		t.Fatal("a served network was revoked")
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "gw"}, gateway); err != nil {
		t.Fatal(err)
	}
	if err := f.project.Delete(context.Background(), gateway); err != nil {
		t.Fatal(err)
	}
	if f.sweep(); !f.enabled(name) {
		t.Fatal("a network no gateway serves was revoked at the first pass that found it so")
	}
	f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter)
	if f.sweep(); f.enabled(name) {
		t.Fatal("a network no gateway serves is still enabled after the hold")
	}
}

// A Location whose placement turns not Ready keeps its settings through the
// hold, and starts the hold again once it has been served in between, so a
// placement that flaps ends no session.
func TestWorkloadIdentityRendererHoldsALocationBeforeRevoking(t *testing.T) {
	f := newWIFixture(t, nil)
	name := f.delivered()[0].GetName()
	f.setPlacementReady(false)
	f.sweep()
	f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter - time.Second)
	if f.sweep(); !f.enabled(name) {
		t.Fatal("revoked within the hold")
	}
	f.setPlacementReady(true)
	f.sweep()
	f.setPlacementReady(false)
	f.clock = f.clock.Add(time.Second)
	if f.sweep(); !f.enabled(name) {
		t.Fatal("a Location served in between was revoked by the hold that ran before it")
	}
	f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter)
	if f.sweep(); f.enabled(name) {
		t.Fatal("still enabled after a whole hold without a ready placement")
	}
}

// A network deleted, or re-created under its name, is revoked at the first
// pass: that's no passing state.
func TestWorkloadIdentityRendererRevokesAGoneNetworkAtOnce(t *testing.T) {
	for name, recreate := range map[string]bool{"deleted": false, "re-created": true} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			object := f.delivered()[0].GetName()
			network := &unstructured.Unstructured{}
			network.SetGroupVersionKind(networkGVK)
			if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "net"},
				network); err != nil {
				t.Fatal(err)
			}
			if err := f.project.Delete(context.Background(), network); err != nil {
				t.Fatal(err)
			}
			if recreate {
				network.SetUID("network-uid-2")
				network.SetResourceVersion("")
				if err := f.project.Create(context.Background(), network); err != nil {
					t.Fatal(err)
				}
			}
			if f.sweep(); f.enabled(object) {
				t.Fatalf("a %s network's settings are still enabled", name)
			}
		})
	}
}

// A project whose control plane can't be reached keeps its settings, as in an
// outage, while it still exists in Milo's root; once it's gone from there, its
// settings are revoked at the first pass.
func TestWorkloadIdentityRendererRevokesADeletedProjectsSettings(t *testing.T) {
	f := newWIFixture(t, nil)
	name := f.delivered()[0].GetName()
	f.renderer.ProjectClient = func(context.Context, string) (client.Client, error) {
		return nil, errors.New("the project's control plane is unreachable")
	}
	if f.sweep(); !f.enabled(name) {
		t.Fatal("an existing project's settings were revoked while its control plane was unreachable")
	}
	project := &unstructured.Unstructured{}
	project.SetGroupVersionKind(projectGVK)
	project.SetName("project-a")
	if err := f.root.Delete(context.Background(), project); err != nil {
		t.Fatal(err)
	}
	if f.sweep(); f.enabled(name) {
		t.Fatal("a deleted project's settings are still enabled")
	}
}

// A change to any issuer asks for every gateway in its project, in every
// namespace; a project whose gateways can't be listed asks for none.
func TestProjectGatewaysMapsAnIssuerToEveryGateway(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := connectv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	issuer := unstructuredOf(workloadIdentityIssuerGVK)
	issuer.SetName("idp")
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"}},
		&connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "edge"}}).Build()
	got := map[string]bool{}
	for _, request := range projectGateways(context.Background(), project, issuer) {
		got[request.String()] = true
	}
	if len(got) != 2 || !got["default/gw"] || !got["team/edge"] {
		t.Fatalf("projectGateways = %v, want default/gw and team/edge", got)
	}
	unlisted := fake.NewClientBuilder().WithScheme(runtime.NewScheme()).Build()
	if requests := projectGateways(context.Background(), unlisted, issuer); len(requests) != 0 {
		t.Fatalf("projectGateways without gateways' kind = %v, want none", requests)
	}
	if watch := issuerInputWatch(); watch.obj.GetObjectKind().GroupVersionKind() != workloadIdentityIssuerGVK {
		t.Fatalf("the issuer watch is on %v", watch.obj.GetObjectKind().GroupVersionKind())
	}
	if watch := networkRuleInputWatch(); watch.obj.GetObjectKind().GroupVersionKind() !=
		workloadidentity.NetworkRuleGVK {
		t.Fatalf("the network rule watch is on %v", watch.obj.GetObjectKind().GroupVersionKind())
	}
}

// hubObject returns the hub's object name.
func (f *wiFixture) hubObject(name string) *unstructured.Unstructured {
	f.t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK)
	if err := f.hub.Get(context.Background(), client.ObjectKey{Namespace: "masque-system", Name: name}, u); err != nil {
		f.t.Fatal(err)
	}
	return u
}

// Two projects may each have network "net" in namespace "default" at one
// Location: each gets its own object, pool and placement on the hub, in
// either order, and neither's sweep or deletion touches the other's.
func TestWorkloadIdentityRendererKeepsTwoProjectsApart(t *testing.T) {
	for _, order := range [][]string{{"project-a", "project-b"}, {"project-b", "project-a"}} {
		t.Run(strings.Join(order, "-then-"), func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.addProject("project-b")
			for _, project := range order {
				if _, err := f.renderer.Deliver(context.Background(), project, f.projects[project], "default",
					"net"); err != nil {
					t.Fatal(err)
				}
			}
			names := map[string]string{}
			for _, project := range order {
				names[project] = workloadidentity.ObjectName(project, "default", "net", wiMetro)
			}
			if names["project-a"] == names["project-b"] {
				t.Fatal("two projects' networks share one object name")
			}
			poolOf := func(project string) string {
				prefix, _, _ := unstructured.NestedString(f.hubObject(names[project]).Object, "spec", "pool", "prefix")
				return prefix
			}
			want := map[string]struct{ networkUID, prefix string }{
				"project-a": {"network-uid", poolOf("project-a")}, "project-b": {"network-uid-b", poolOf("project-b")}}
			if want["project-a"].prefix == "" || want["project-a"].prefix == want["project-b"].prefix {
				t.Fatalf("the projects' networks hold pools %v", want)
			}
			check := func(when string) {
				t.Helper()
				for project, name := range names {
					u := f.hubObject(name)
					uid, _, _ := unstructured.NestedString(u.Object, "spec", "networkUID")
					prefix, _, _ := unstructured.NestedString(u.Object, "spec", "pool", "prefix")
					if !f.enabled(name) || uid != want[project].networkUID || prefix != want[project].prefix ||
						u.GetAnnotations()[workloadidentity.AnnotationNetwork] != project+"/default/net/"+wiMetro {
						t.Fatalf("%s: %s's object: enabled %t, network UID %s, pool %s", when, project, f.enabled(name),
							uid, prefix)
					}
					policy := &unstructured.Unstructured{}
					policy.SetGroupVersionKind(schema.GroupVersionKind{Group: "policy.karmada.io", Version: "v1alpha1",
						Kind: "PropagationPolicy"})
					if err := f.hub.Get(context.Background(), client.ObjectKey{Namespace: "masque-system",
						Name: name}, policy); err != nil {
						t.Fatalf("%s: %s's placement: %v", when, project, err)
					}
				}
			}
			check("delivered")
			f.sweep()
			check("swept")

			network := &unstructured.Unstructured{}
			network.SetGroupVersionKind(networkGVK)
			network.SetNamespace("default")
			network.SetName("net")
			if err := f.projects["project-b"].Delete(context.Background(), network); err != nil {
				t.Fatal(err)
			}
			f.sweep()
			if f.enabled(names["project-b"]) {
				t.Fatal("project-b's deleted network is still delivered")
			}
			delete(names, "project-b")
			check("project-b's network deleted")
		})
	}
}

// What a project's settings leave out is logged at the default level once each
// time it changes, not on every pass, in any order, per project.
func TestReportLeftOutLogsEachChangeOnce(t *testing.T) {
	r := &WorkloadIdentityRenderer{}
	for i, step := range []struct {
		leftOut []string
		logged  bool
	}{
		{nil, false},
		{[]string{"issuer b: Refused", "issuer a: DuplicateIssuer"}, true},
		{[]string{"issuer a: DuplicateIssuer", "issuer b: Refused"}, false},
		{[]string{"issuer a: DuplicateIssuer"}, true},
		{nil, true},
		{nil, false},
	} {
		if logged := r.reportLeftOut(logr.Discard(), "issuers/project-a", step.leftOut); logged != step.logged {
			t.Fatalf("step %d: logged %t, want %t", i, logged, step.logged)
		}
	}
	if !r.reportLeftOut(logr.Discard(), "issuers/project-b", []string{"issuer a: DuplicateIssuer"}) {
		t.Fatal("another project's change wasn't logged")
	}
}

// staleMapping is what reading a kind no longer served answers through a
// stale REST mapping: a 404 that apimachinery reads as NotFound.
var staleMapping = apierrors.NewGenericServerResponse(http.StatusNotFound, "get",
	schema.GroupResource{Group: "networking.datumapis.com", Resource: "networks"}, "", "", 0, false)

// A read that says the network is missing revokes at once only when listing
// networks by its name confirms it; a listing that fails, as through a stale
// mapping, or that still finds it, keeps the settings.
func TestWorkloadIdentityRendererConfirmsAMissingNetwork(t *testing.T) {
	if !apierrors.IsNotFound(staleMapping) {
		t.Fatal("the stale mapping's answer isn't read as NotFound, so this test proves nothing")
	}
	for name, lists := range map[string]error{"a stale mapping": staleMapping, "listed after all": nil} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			object := f.delivered()[0].GetName()
			f.networkReads, f.networkLists = staleMapping, lists
			if err := f.renderer.Sweep(context.Background()); (err != nil) != (lists != nil) {
				t.Fatalf("sweep: %v", err)
			}
			if !f.enabled(object) {
				t.Fatal("a network a listing didn't confirm missing was revoked")
			}
		})
	}
}

// A read that says the project is missing from Milo's root revokes or
// suspends only when listing Projects by its name confirms it.
func TestWorkloadIdentityRendererConfirmsAMissingProject(t *testing.T) {
	f := newWIFixture(t, nil)
	object := f.delivered()[0]
	f.projectReads = apierrors.NewNotFound(schema.GroupResource{Group: projectGVK.Group, Resource: "projects"},
		"project-a")
	f.projectLists = staleMapping
	if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); err == nil {
		t.Fatal("Deliver succeeded with the project's suspension unknown")
	}
	if configurationOf(*f.hubObject(object.GetName())) != configurationOf(object) {
		t.Fatal("an unconfirmed missing project changed the delivered settings")
	}
	f.renderer.ProjectClient = func(context.Context, string) (client.Client, error) {
		return nil, errors.New("the project's control plane is unreachable")
	}
	if err := f.renderer.Sweep(context.Background()); err == nil {
		t.Fatal("the sweep succeeded with the project's existence unknown")
	}
	if !f.enabled(object.GetName()) {
		t.Fatal("an unreachable project's settings were revoked, its absence unconfirmed")
	}
}

// The hold before revoking an unserved Location starts over after a pass
// that can't judge it, and for another object under the same name, so the
// revocation comes only after a whole hold observed without an endpoint.
func TestWorkloadIdentityRendererStartsTheHoldOver(t *testing.T) {
	for name, interrupt := range map[string]func(f *wiFixture, object string){
		"a pass that can't judge it": func(f *wiFixture, _ string) {
			f.networkReads = errors.New("the network can't be read")
			if err := f.renderer.Sweep(context.Background()); err == nil {
				f.t.Fatal("the sweep succeeded without reading the network")
			}
			f.networkReads = nil
		},
		"a hub that can't be listed": func(f *wiFixture, _ string) {
			f.hubLists = errors.New("the hub can't be listed")
			if err := f.renderer.Sweep(context.Background()); err == nil {
				f.t.Fatal("the sweep succeeded without listing the hub")
			}
			f.hubLists = nil
		},
		"another object under the name": func(f *wiFixture, object string) {
			u := f.hubObject(object)
			if err := f.hub.Delete(context.Background(), u); err != nil {
				f.t.Fatal(err)
			}
			u.SetResourceVersion("")
			u.SetUID("another-uid")
			if err := f.hub.Create(context.Background(), u); err != nil {
				f.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			object := f.delivered()[0].GetName()
			f.setPlacementReady(false)
			f.sweep()
			f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter / 2)
			interrupt(f, object)
			f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter / 2)
			if f.sweep(); !f.enabled(object) {
				t.Fatal("revoked by a hold that ran across " + name)
			}
			f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter)
			if f.sweep(); f.enabled(object) {
				t.Fatal("still enabled after a whole hold without a ready placement")
			}
		})
	}
}

// mustSetStatus sets a field of u's status.
func mustSetStatus(t *testing.T, u *unstructured.Unstructured, value any, field string) {
	t.Helper()
	if err := unstructured.SetNestedField(u.Object, value, "status", field); err != nil {
		t.Fatal(err)
	}
}

// A network being deleted counts as gone, though a finalizer holds it and its
// rule is still accepted: its settings are revoked at the first pass, and no
// pass delivers them again.
func TestWorkloadIdentityRendererRevokesANetworkBeingDeleted(t *testing.T) {
	f := newWIFixture(t, nil)
	object := f.delivered()[0].GetName()
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(networkGVK)
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "net"},
		network); err != nil {
		t.Fatal(err)
	}
	network.SetFinalizers([]string{"test.example.com/hold"})
	if err := f.project.Update(context.Background(), network); err != nil {
		t.Fatal(err)
	}
	if err := f.project.Delete(context.Background(), network); err != nil {
		t.Fatal(err)
	}
	if f.sweep(); f.enabled(object) {
		t.Fatal("a network being deleted is still delivered")
	}
	if f.delivered(); f.enabled(object) {
		t.Fatal("a pass delivered a network being deleted again")
	}
}

// The renderer refuses to start without Milo's root client, which revokes a
// deleted project's settings and reads suspensions.
func TestWorkloadIdentityRendererNeedsTheRootClient(t *testing.T) {
	if err := (&WorkloadIdentityRenderer{}).SetupWithManager(nil); err == nil {
		t.Fatal("the renderer started without Milo's root client")
	}
}

// A rule read before the issuers but changed while they were read is never
// compiled with the issuer status read then: a rule disabled while its issuer
// moves to new required claims isn't delivered with them, even for one pass.
// A rule unchanged across an issuer's edit is compiled with the edit, one
// relabelled meanwhile is read again and compiled, and
// one that keeps changing on every read is left out.
func TestWorkloadIdentityRendererNeverPairsARuleChangedDuringTheIssuerRead(t *testing.T) {
	for name, tc := range map[string]struct {
		disable, restatus, everyRead, editIssuer, compiled bool
	}{
		"a rule disabled meanwhile":     {disable: true, editIssuer: true},
		"an unchanged rule":             {editIssuer: true, compiled: true},
		"a rule relabelled meanwhile":   {restatus: true, compiled: true},
		"a rule changing on every read": {restatus: true, everyRead: true, editIssuer: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.delivered()
			reads := 0
			var hook func()
			hook = func() {
				reads++
				if tc.everyRead {
					f.beforeIssuerRead = hook
				}
				rule := acceptedNetworkRule(t)
				if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(rule), rule); err != nil {
					t.Fatal(err)
				}
				if tc.disable {
					mustSet(t, rule, true, "spec", "disabled")
				}
				if tc.restatus {
					rule.SetLabels(map[string]string{"rewrites": fmt.Sprint(reads)})
				}
				if tc.disable || tc.restatus {
					if err := f.project.Update(context.Background(), rule); err != nil {
						t.Fatal(err)
					}
				}
				if !tc.editIssuer {
					return
				}
				issuer := usableIssuer()
				if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(issuer), issuer); err != nil {
					t.Fatal(err)
				}
				issuer.SetGeneration(2)
				mustSetStatus(t, issuer, int64(2), "observedGeneration")
				mustSetStatus(t, issuer, map[string]any{"env": "b"}, "requiredClaims")
				if err := f.project.Update(context.Background(), issuer); err != nil {
					t.Fatal(err)
				}
			}
			f.beforeIssuerRead = hook
			configuration := configurationOf(f.delivered()[0])
			compiled := strings.Contains(configuration, `"NetworkAccessRule/join/rule-uid"`)
			withEdit := strings.Contains(configuration, `"env":"b"`)
			if compiled != tc.compiled || (compiled && withEdit != tc.editIssuer) {
				t.Fatalf("compiled %t with the issuer's edit %t, want %t and %t: %s", compiled, withEdit,
					tc.compiled, tc.editIssuer, configuration)
			}
		})
	}
}

// mustSet sets a field of u.
func mustSet(t *testing.T, u *unstructured.Unstructured, value any, fields ...string) {
	t.Helper()
	if err := unstructured.SetNestedField(u.Object, value, fields...); err != nil {
		t.Fatal(err)
	}
}

// resourceBindingGVK is the binding Karmada keeps for each delivered object.
var resourceBindingGVK = schema.GroupVersionKind{Group: "work.karmada.io", Version: "v1alpha2",
	Kind: "ResourceBinding"}

// bind writes the hub object name's ResourceBinding as Karmada keeps it:
// scheduled to one cell, with that cell's Ready reason reflected.
func (f *wiFixture) bind(name, reason string) {
	f.t.Helper()
	binding := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"clusters": []any{map[string]any{"name": "cell-a"}}},
		"status": map[string]any{"aggregatedStatus": []any{map[string]any{"clusterName": "cell-a",
			"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "False",
				"reason": reason}}}}}},
	}}
	binding.SetGroupVersionKind(resourceBindingGVK)
	binding.SetNamespace("masque-system")
	binding.SetName(name + "-networkworkloadidentity")
	// A cell's later answer replaces its earlier one.
	if err := f.hub.Delete(context.Background(), binding); err != nil && !apierrors.IsNotFound(err) {
		f.t.Fatal(err)
	}
	if err := f.hub.Create(context.Background(), binding); err != nil {
		f.t.Fatal(err)
	}
}
