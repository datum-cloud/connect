package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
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
)

var (
	demandRequestGVK     = schema.GroupVersionKind{Group: "connect.datumapis.com", Version: "v1alpha1", Kind: "GatewayProvisioningRequest"}
	demandPolicyGVK      = schema.GroupVersionKind{Group: "policy.karmada.io", Version: "v1alpha1", Kind: "PropagationPolicy"}
	demandCertificateGVK = schema.GroupVersionKind{Group: "certificates.miloapis.com", Version: "v1alpha1", Kind: "TLSCertificate"}
	demandRecordGVK      = schema.GroupVersionKind{Group: "dns.networking.miloapis.com", Version: "v1alpha1", Kind: "DNSRecordSet"}
	demandSecretName     = regexp.MustCompile(`^ce-[0-9a-f]{40}-[0-9a-f]{64}$`)
)

func unstructuredObject(gvk schema.GroupVersionKind, namespace, name string) *unstructured.Unstructured {
	result := &unstructured.Unstructured{}
	result.SetGroupVersionKind(gvk)
	result.SetNamespace(namespace)
	result.SetName(name)
	return result
}

// demandWorld is a service Project, certificate store, Karmada hub (with a
// simulated scheduler and status reflector) and customer project for one
// gateway Location. The controller only ever sees the hub through admission
// checks equivalent to the demand identity's policy.
type demandWorld struct {
	t                        *testing.T
	ctx                      context.Context
	clock                    time.Time
	store, certificates, hub client.Client
	hubRaw, customer         client.Client
	// ipamBlocks counts the /96s the simulated IPAM service has bound;
	// ipamStalled leaves new claims unbound.
	ipamBlocks     int
	ipamStalled    bool
	service        *endpoints.Service
	gateway        *connectv1alpha1.ConnectGateway
	placement      *connectv1alpha1.ConnectGatewayPlacement
	name, hostname string
	assignment     connectv1alpha1.EndpointAssignment
	memberCreated  time.Time
	deletions      []string
	issued         map[string][]byte
	issuedKeys     map[string][]byte
	// member is the request as last dispatched to cell-a; secretCluster
	// steers where the simulated scheduler places each Secret (default cell-a).
	member        *unstructured.Unstructured
	secretCluster map[string]string
	// keyUpdates counts authorized key updates; projects holds customer
	// projects other than "customer".
	keyUpdates int
	projects   map[string]client.Client
	// unreachable makes the external reachability check fail; reachability
	// counts the checks run.
	unreachable  error
	reachability int
	// noCell simulates a Location with no gateway-enabled member cluster:
	// the scheduler finds no cluster fit for the request.
	noCell bool
	// failBindingList makes hub ResourceBinding lists fail.
	failBindingList bool
}

func newDemandWorld(t *testing.T) *demandWorld {
	t.Helper()
	world := &demandWorld{t: t, ctx: context.Background(), clock: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), issued: map[string][]byte{}, issuedKeys: map[string][]byte{}, secretCluster: map[string]string{}}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, connectv1alpha1.AddToScheme, bindingapi.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	stamp := func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if obj.GetUID() == "" {
			obj.SetUID(types.UID(fmt.Sprintf("uid-%s-%d", obj.GetName(), world.clock.UnixNano())))
		}
		if created := obj.GetCreationTimestamp(); created.IsZero() {
			obj.SetCreationTimestamp(metav1.NewTime(world.clock))
		}
		// The IPAM service binds a claim to the next free /96 of the subnet.
		if claim, ok := obj.(*unstructured.Unstructured); ok && claim.GroupVersionKind() == ipClaimGVK && !world.ipamStalled {
			world.ipamBlocks++
			claim.Object["status"] = map[string]any{"phase": "Bound", "allocatedCIDR": fmt.Sprintf("fd20:db8:4c:0:0:%x::/96", world.ipamBlocks)}
		}
		return target.Create(ctx, obj, opts...)
	}
	request := unstructuredObject(demandRequestGVK, "", "")
	build := func(funcs interceptor.Funcs, objects ...client.Object) client.WithWatch {
		funcs.Create = stamp
		return fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&connectv1alpha1.ConnectEndpoint{}, &connectv1alpha1.ConnectGatewayPlacement{}, &connectv1alpha1.ConnectGateway{}, &connectv1alpha1.ConnectNetworkBinding{}, &connectv1alpha1.Connector{}, request, unstructuredObject(demandKeyGVK, "", "")).WithObjects(objects...).WithInterceptorFuncs(funcs).Build()
	}
	world.certificates = build(interceptor.Funcs{})
	zone := unstructuredObject(schema.GroupVersionKind{Group: demandRecordGVK.Group, Version: demandRecordGVK.Version, Kind: "DNSZone"}, "service", "shared")
	zone.Object["spec"] = map[string]any{"domainName": "connect.example.test"}
	world.store = build(interceptor.Funcs{Delete: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		world.deletions = append(world.deletions, "project/"+obj.GetObjectKind().GroupVersionKind().Kind+"/"+obj.GetName())
		if err := target.Delete(ctx, obj, opts...); err != nil {
			return err
		}
		// The certificate system removes the stored key with its request.
		if obj.GetObjectKind().GroupVersionKind() == demandCertificateGVK {
			var stored corev1.SecretList
			if err := world.certificates.List(ctx, &stored); err != nil {
				return err
			}
			for index := range stored.Items {
				if err := world.certificates.Delete(ctx, &stored.Items[index]); err != nil {
					return err
				}
			}
		}
		return nil
	}}, zone)
	world.hubRaw = build(interceptor.Funcs{})
	world.hub = interceptor.NewClient(world.hubRaw.(client.WithWatch), world.admission())

	project := unstructuredObject(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "customer")
	project.SetUID("customer-uid")
	world.gateway = &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connectv1alpha1.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "dfw"}}}}}
	location := unstructuredObject(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "dfw")
	location.SetUID("location-uid")
	location.Object["spec"] = map[string]any{"topology": map[string]any{"region": "dfw"}}
	world.placement = &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(world.gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))}, Namespace: "default", Name: "gw-dfw", Labels: map[string]string{"connect.datum.net/gateway": "gw"}}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: "dfw"}}
	world.customer = build(interceptor.Funcs{}, world.gateway, location, world.placement)
	now := func() time.Time { return world.clock }
	driver := &endpoints.KubernetesDriver{Project: world.store, Karmada: world.hub, Certificates: world.certificates, CertificateNamespace: "certificates", RuntimeNamespace: endpoints.CellNamespace, Zone: "shared", Domain: "connect.example.test", Now: now}
	world.service = &endpoints.Service{Demand: driver, Reconciler: &endpoints.Reconciler{Project: world.store, Now: now, ExpiryMargin: 5 * time.Minute}, Root: build(interceptor.Funcs{}, project), Customer: func(_ context.Context, project string) (client.Client, error) {
		if other, ok := world.projects[project]; ok {
			return other, nil
		}
		return world.customer, nil
	}, Namespace: "service", Domain: "connect.example.test", Provision: true}
	world.service.CheckReachability = func(_ context.Context, hostname, certificateRevision string, addresses connectv1alpha1.EndpointAddresses) error {
		world.reachability++
		endpoint := world.endpoint()
		if hostname != endpoint.Spec.Hostname || certificateRevision != endpoint.Status.CertificateRevision || addresses != world.assignment.Addresses {
			t.Errorf("reachability checked %s/%s/%+v, want the endpoint's hostname, certificate and assigned addresses", hostname, certificateRevision, addresses)
		}
		return world.unreachable
	}
	// Checks run inline so each sweep sees its own check's result; the
	// background path has its own tests.
	world.service.RunReachabilityCheck = func(check func()) { check() }
	world.name = endpoints.Name("customer-uid", "gw-uid", "dfw")
	world.assignment = connectv1alpha1.EndpointAssignment{Cell: "cell-a", Provider: "shared", ProviderUID: "provider-uid", Frontend: "a.example.test", ListenerRef: connectv1alpha1.EndpointListenerReference{Namespace: "masque", Name: "public", UID: "listener-uid", ServiceRef: connectv1alpha1.EndpointVPCReference{Namespace: "ingress", Name: "public", UID: "service-uid"}, TCPBackendPort: 8443, UDPBackendPort: 8443}, Addresses: connectv1alpha1.EndpointAddresses{IPv4: "192.0.2.10", IPv6: "2001:db8::10"}}
	return world
}

// admission enforces what the hub admission policy allows the demand
// identity: request updates only to revision/certificateRef, policies that
// select only their request and content-addressed Secrets spread to one
// cluster by labels (at most eight selectors), immutable Secrets, and deletes
// with UID and resourceVersion preconditions. Reads follow the hub roles: no
// Works, Clusters or Secret listing, and bindings only in the runtime
// namespace.
func (world *demandWorld) admission() interceptor.Funcs {
	t := world.t
	return interceptor.Funcs{
		Update: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, secret := obj.(*corev1.Secret); secret {
				t.Error("Secret content must be immutable")
				return apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, obj.GetName(), fmt.Errorf("immutable"))
			}
			current, ok := obj.(*unstructured.Unstructured)
			if !ok {
				return target.Update(ctx, obj, opts...)
			}
			old := unstructuredObject(current.GroupVersionKind(), current.GetNamespace(), current.GetName())
			if err := target.Get(ctx, client.ObjectKeyFromObject(old), old); err != nil {
				return err
			}
			if !reflect.DeepEqual(old.GetLabels(), current.GetLabels()) || !reflect.DeepEqual(old.GetAnnotations(), current.GetAnnotations()) {
				t.Errorf("%s metadata changed by the controller", current.GetKind())
			}
			switch current.GroupVersionKind() {
			case demandRequestGVK:
				before, after := map[string]any{}, map[string]any{}
				for key, value := range old.Object["spec"].(map[string]any) {
					before[key] = value
				}
				for key, value := range current.Object["spec"].(map[string]any) {
					after[key] = value
				}
				for _, mutable := range []string{"revision", "certificateRef"} {
					delete(before, mutable)
					delete(after, mutable)
				}
				if !reflect.DeepEqual(before, after) {
					t.Errorf("request identity changed: %v -> %v", old.Object["spec"], current.Object["spec"])
				}
			case demandPolicyGVK:
				world.checkPolicy(current)
				if demandKeyName.MatchString(current.GetName()) {
					t.Errorf("authorized key policy %s updated", current.GetName())
				}
			case demandKeyGVK:
				world.keyUpdates++
				world.checkKey(current)
				for _, field := range []string{"publicKey", "endpointRef", "vpcRef"} {
					if !reflect.DeepEqual(old.Object["spec"].(map[string]any)[field], current.Object["spec"].(map[string]any)[field]) {
						t.Errorf("authorized key %s changed immutable %s", current.GetName(), field)
					}
				}
			}
			return target.Update(ctx, obj, opts...)
		},
		Create: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if policy, ok := obj.(*unstructured.Unstructured); ok && policy.GroupVersionKind() == demandPolicyGVK {
				world.checkPolicy(policy)
			}
			if key, ok := obj.(*unstructured.Unstructured); ok && key.GroupVersionKind() == demandKeyGVK {
				world.checkKey(key)
			}
			if secret, ok := obj.(*corev1.Secret); ok && (secret.Type != corev1.SecretTypeTLS || !demandSecretName.MatchString(secret.Name)) {
				t.Errorf("unexpected Secret %s", secret.Name)
			}
			return target.Create(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			pre := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
			if pre == nil || pre.UID == nil || *pre.UID == "" || pre.ResourceVersion == nil || *pre.ResourceVersion == "" {
				t.Errorf("unguarded hub delete of %s", obj.GetName())
			}
			kind := obj.GetObjectKind().GroupVersionKind().Kind
			if _, secret := obj.(*corev1.Secret); secret {
				kind = "Secret"
			}
			world.deletions = append(world.deletions, "hub/"+kind+"/"+obj.GetName())
			return target.Delete(ctx, obj, opts...)
		},
		Get: func(ctx context.Context, target client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if u, ok := obj.(*unstructured.Unstructured); ok && (u.GroupVersionKind().Group == "work.karmada.io" || u.GroupVersionKind().Group == "cluster.karmada.io") {
				t.Errorf("the demand identity cannot get %s", u.GetKind())
				return apierrors.NewForbidden(schema.GroupResource{Group: u.GroupVersionKind().Group}, key.Name, fmt.Errorf("forbidden"))
			}
			return target.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, target client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			switch list.(type) {
			case *corev1.SecretList:
				t.Error("the demand identity cannot list Secrets")
			case *bindingapi.ResourceBindingList:
				if world.failBindingList {
					return fmt.Errorf("hub unavailable")
				}
				if (&client.ListOptions{}).ApplyOptions(opts).Namespace != endpoints.CellNamespace {
					t.Error("the demand identity lists bindings only in the runtime namespace")
				}
			case *unstructured.UnstructuredList:
				t.Errorf("unexpected hub list %s", list.GetObjectKind().GroupVersionKind())
			}
			return target.List(ctx, list, opts...)
		},
	}
}

func (world *demandWorld) checkPolicy(policy *unstructured.Unstructured) {
	selectors, _, _ := unstructured.NestedSlice(policy.Object, "spec", "resourceSelectors")
	if len(selectors) > 8 {
		world.t.Errorf("policy exceeds the eight-selector cap: %d", len(selectors))
	}
	for index, item := range selectors {
		selector := item.(map[string]any)
		if demandKeyName.MatchString(policy.GetName()) {
			if len(selectors) != 1 || selector["kind"] != demandKeyGVK.Kind || selector["name"] != policy.GetName() {
				world.t.Errorf("authorized key policy must select only its own key: %v", selectors)
			}
			continue
		}
		if index == 0 && (selector["kind"] != demandRequestGVK.Kind || selector["name"] != policy.GetName()) {
			world.t.Errorf("policy must select its own request first: %v", selector)
		}
		if index > 0 && (selector["kind"] != "Secret" || !demandSecretName.MatchString(fmt.Sprint(selector["name"])) || !strings.HasPrefix(fmt.Sprint(selector["name"]), policy.GetName()+"-")) {
			world.t.Errorf("policy selects a foreign object: %v", selector)
		}
	}
	spread, _, _ := unstructured.NestedSlice(policy.Object, "spec", "placement", "spreadConstraints")
	labels, _, _ := unstructured.NestedStringMap(policy.Object, "spec", "placement", "clusterAffinity", "labelSelector", "matchLabels")
	if len(spread) != 1 || spread[0].(map[string]any)["maxGroups"] != int64(1) || labels["topology.datum.net/location"] == "" {
		world.t.Errorf("policy must spread to exactly one cluster by labels: %v", policy.Object["spec"])
	}
}

func (world *demandWorld) sweep(rounds int) {
	world.t.Helper()
	for range rounds {
		world.clock = world.clock.Add(time.Second)
		world.schedule()
		if err := world.service.Sweep(world.ctx); err != nil {
			world.t.Fatal(err)
		}
		world.schedule()
	}
}

func (world *demandWorld) endpoint() *connectv1alpha1.ConnectEndpoint {
	world.t.Helper()
	endpoint := &connectv1alpha1.ConnectEndpoint{}
	if err := world.store.Get(world.ctx, client.ObjectKey{Namespace: "service", Name: world.name}, endpoint); err != nil {
		world.t.Fatal(err)
	}
	return endpoint
}

func (world *demandWorld) hubGet(obj client.Object) error {
	return world.hubRaw.Get(world.ctx, client.ObjectKeyFromObject(obj), obj)
}

func (world *demandWorld) request() *unstructured.Unstructured {
	world.t.Helper()
	request := unstructuredObject(demandRequestGVK, endpoints.CellNamespace, world.name)
	if err := world.hubGet(request); err != nil {
		world.t.Fatal(err)
	}
	return request
}

// issue completes the service Project certificate with a fresh leaf, as the
// certificate system does, and returns its revision.
func (world *demandWorld) issue() string {
	t := world.t
	t.Helper()
	certificate := unstructuredObject(demandCertificateGVK, "service", world.name)
	if err := world.store.Get(world.ctx, client.ObjectKeyFromObject(certificate), certificate); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(world.clock.UnixNano()), DNSNames: []string{world.hostname}, NotBefore: world.clock.Add(-time.Hour), NotAfter: world.clock.Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	revision := hex.EncodeToString(digest[:])
	uid := sha256.Sum256([]byte(certificate.GetUID()))
	stored := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "certificates", Name: "tc-" + hex.EncodeToString(uid[:16]), Labels: map[string]string{"certificates.miloapis.com/upstream-uid": string(certificate.GetUID())}}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})}}
	world.issued[revision] = stored.Data[corev1.TLSCertKey]
	world.issuedKeys[revision] = stored.Data[corev1.TLSPrivateKeyKey]
	if err := world.certificates.Get(world.ctx, client.ObjectKeyFromObject(stored), &corev1.Secret{}); apierrors.IsNotFound(err) {
		err = world.certificates.Create(world.ctx, stored)
		if err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	} else if err := world.certificates.Update(world.ctx, stored); err != nil {
		t.Fatal(err)
	}
	certificate.Object["status"] = map[string]any{
		"conditions":          []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": certificate.GetGeneration()}},
		"certificateRevision": revision,
		"requiredDNSRecords":  []any{map[string]any{"name": "_acme-challenge." + world.hostname + ".", "type": "CNAME", "content": "token.delegation.example.test."}},
	}
	if err := world.store.Update(world.ctx, certificate); err != nil {
		t.Fatal(err)
	}
	return revision
}

// schedule simulates Karmada: it claims the request for its policy, binds the
// request to cell-a, and binds each hub Secret to the cluster secretCluster
// names (cell-a by default), dropping bindings of deleted Secrets.
func (world *demandWorld) schedule() {
	t := world.t
	t.Helper()
	source := unstructuredObject(demandRequestGVK, endpoints.CellNamespace, world.name)
	policy := unstructuredObject(demandPolicyGVK, endpoints.CellNamespace, world.name)
	if world.hubGet(source) != nil || world.hubGet(policy) != nil {
		return
	}
	if source.GetLabels()[policyapi.PropagationPolicyPermanentIDLabel] == "" {
		source.SetLabels(map[string]string{policyapi.PropagationPolicyPermanentIDLabel: "pid"})
		source.SetAnnotations(map[string]string{policyapi.PropagationPolicyNameAnnotation: policy.GetName(), policyapi.PropagationPolicyNamespaceAnnotation: policy.GetNamespace()})
		if err := world.hubRaw.Update(world.ctx, source); err != nil {
			t.Fatal(err)
		}
		policy.SetLabels(map[string]string{policyapi.PropagationPolicyPermanentIDLabel: "pid"})
		if err := world.hubRaw.Update(world.ctx, policy); err != nil {
			t.Fatal(err)
		}
	}
	var spec policyapi.PropagationSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(policy.Object["spec"].(map[string]any), &spec); err != nil {
		t.Fatal(err)
	}
	bind := func(name, id string, owner client.Object, gvk schema.GroupVersionKind, cluster string) {
		binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: name}}
		binding.Generation = 1
		binding.Labels = map[string]string{policyapi.PropagationPolicyPermanentIDLabel: "pid", bindingapi.ResourceBindingPermanentIDLabel: id}
		binding.Annotations = map[string]string{policyapi.PropagationPolicyNameAnnotation: policy.GetName(), policyapi.PropagationPolicyNamespaceAnnotation: policy.GetNamespace()}
		binding.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(owner, gvk)}
		binding.Spec.Resource = bindingapi.ObjectReference{APIVersion: gvk.GroupVersion().String(), Kind: gvk.Kind, Namespace: owner.GetNamespace(), Name: owner.GetName(), UID: owner.GetUID(), ResourceVersion: owner.GetResourceVersion()}
		binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: cluster}}
		binding.Spec.Placement = &spec.Placement
		binding.Status.SchedulerObservedGeneration = 1
		binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionTrue}}
		if cluster == "" {
			binding.Spec.Clusters = nil
			binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionFalse, Reason: bindingapi.BindingReasonNoClusterFit}}
		}
		if err := world.hubRaw.Create(world.ctx, binding); err != nil {
			t.Fatal(err)
		}
	}
	requestBinding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(requestBinding); apierrors.IsNotFound(err) {
		cluster := "cell-a"
		if world.noCell {
			cluster = ""
		}
		bind(world.name+"-binding", "bid", source, demandRequestGVK, cluster)
		world.memberCreated = source.GetCreationTimestamp().Add(time.Second)
	} else if err != nil {
		t.Fatal(err)
	} else if len(requestBinding.Spec.Clusters) == 0 && requestBinding.Spec.Resource.UID == source.GetUID() && requestBinding.Spec.Resource.ResourceVersion != source.GetResourceVersion() {
		// Karmada does not look at a NoClusterFit binding again when a
		// cluster starts to fit. Only a change to the request template bumps
		// the binding's generation, and the scheduler runs again.
		requestBinding.Generation++
		requestBinding.Spec.Resource.ResourceVersion = source.GetResourceVersion()
		requestBinding.Status.SchedulerObservedGeneration = requestBinding.Generation
		if world.noCell {
			requestBinding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionFalse, Reason: bindingapi.BindingReasonNoClusterFit}}
		} else {
			requestBinding.Spec.Clusters = []bindingapi.TargetCluster{{Name: "cell-a"}}
			requestBinding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionTrue, Reason: bindingapi.BindingReasonSuccess}}
		}
		if err := world.hubRaw.Update(world.ctx, requestBinding); err != nil {
			t.Fatal(err)
		}
	}
	var bindings bindingapi.ResourceBindingList
	if err := world.hubRaw.List(world.ctx, &bindings); err != nil {
		t.Fatal(err)
	}
	for index := range bindings.Items {
		binding := &bindings.Items[index]
		if binding.Spec.Resource.Kind != "Secret" {
			continue
		}
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: binding.Spec.Resource.Name}}
		if err := world.hubGet(secret); apierrors.IsNotFound(err) || (err == nil && secret.UID != binding.Spec.Resource.UID) {
			if err := world.hubRaw.Delete(world.ctx, binding); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
	selectors, _, _ := unstructured.NestedSlice(policy.Object, "spec", "resourceSelectors")
	for _, item := range selectors[1:] {
		name := item.(map[string]any)["name"].(string)
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: name}}
		if err := world.hubGet(secret); apierrors.IsNotFound(err) {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		if err := world.hubGet(&bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: name + "-secret"}}); apierrors.IsNotFound(err) {
			cluster := world.secretCluster[name]
			if cluster == "" {
				cluster = "cell-a"
			}
			bind(name+"-secret", "bid-"+name, secret, corev1.SchemeGroupVersion.WithKind("Secret"), cluster)
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

// reschedule moves an existing Secret binding to another cluster, as
// Karmada may after a cluster change.
func (world *demandWorld) reschedule(secret, cluster string) {
	t := world.t
	t.Helper()
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: secret + "-secret"}}
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: cluster}}
	binding.Generation++
	binding.Status.SchedulerObservedGeneration = binding.Generation
	if err := world.hubRaw.Update(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	world.secretCluster[secret] = cluster
}

// place simulates Karmada dispatching the current request spec to cell-a.
// Once the Work is applied, the binding aggregates the hook's bare Pending
// reflection until the member reports.
func (world *demandWorld) place() {
	t := world.t
	t.Helper()
	world.schedule()
	world.member = world.request()
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	if len(binding.Status.AggregatedStatus) == 0 {
		binding.Status.AggregatedStatus = []bindingapi.AggregatedStatusItem{{ClusterName: "cell-a", Applied: true, Health: bindingapi.ResourceUnknown, Status: &runtime.RawExtension{Raw: []byte(`{"phase":"Pending"}`)}}}
		if err := world.hubRaw.Update(world.ctx, binding); err != nil {
			t.Fatal(err)
		}
	}
}

// report reflects the member's status, as the Lua hook projects it and
// Karmada aggregates it onto the request's binding, for the spec the member
// currently holds (the last dispatched request).
func (world *demandWorld) report(phase, reason string, change func(map[string]any)) {
	t := world.t
	t.Helper()
	member := world.member
	if member == nil {
		t.Fatal("request never dispatched")
	}
	spec := member.Object["spec"].(map[string]any)
	evidence := map[string]any{"phase": phase, "memberUID": "member-uid", "memberGeneration": 1, "memberCreated": world.memberCreated, "sourceUID": string(member.GetUID()), "bindingID": "bid", "workID": "wid", "namespace": member.GetNamespace(), "name": member.GetName(), "location": spec["location"], "hostname": spec["hostname"], "revision": spec["revision"], "certificateRef": spec["certificateRef"], "observedAt": world.clock, "capacity": map[string]any{"assignment": world.assignment, "listenerGeneration": 1, "listenerResourceVersion": "42"}}
	if reason != "" {
		evidence["reason"] = reason
	}
	if phase == "Serving" {
		evidence["serving"] = map[string]any{"revision": spec["revision"], "certificateRevision": spec["certificateRef"].(map[string]any)["revision"]}
	}
	if change != nil {
		change(evidence)
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	binding.Status.AggregatedStatus = []bindingapi.AggregatedStatusItem{{ClusterName: "cell-a", Applied: true, Health: bindingapi.ResourceHealthy, Status: &runtime.RawExtension{Raw: raw}}}
	if err := world.hubRaw.Update(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
}

// observe sweeps once so the placement epoch is current, then reports, so
// the report postdates the epoch as the capacity monitor requires.
func (world *demandWorld) observe(phase, reason string, change func(map[string]any)) {
	world.t.Helper()
	world.place()
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report(phase, reason, change)
	world.sweep(1)
}

func (world *demandWorld) records() map[string]string {
	world.t.Helper()
	found := map[string]string{}
	for _, suffix := range []string{"challenge", "route-a", "route-aaaa"} {
		record := unstructuredObject(demandRecordGVK, "service", world.name+"-"+suffix)
		err := world.store.Get(world.ctx, client.ObjectKeyFromObject(record), record)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			world.t.Fatal(err)
		}
		recordType, _, _ := unstructured.NestedString(record.Object, "spec", "recordType")
		entries, _, _ := unstructured.NestedSlice(record.Object, "spec", "records")
		content, _, _ := unstructured.NestedString(entries[0].(map[string]any), strings.ToLower(recordType), "content")
		found[suffix] = recordType + " " + content
	}
	return found
}

// gatewayReady runs the gateway controller's placement and status steps.
func (world *demandWorld) gatewayReady() (bool, bool) {
	t := world.t
	t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		t.Fatal(err)
	}
	selected := map[string]string{"dfw": "dfw"}
	if err := world.service.Sync(world.ctx, world.customer, "customer", gateway, selected); err != nil {
		t.Fatal(err)
	}
	if err := updateManagedEndpointStatus(world.ctx, world.customer, gateway, selected); err != nil {
		t.Fatal(err)
	}
	placement := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.placement), placement); err != nil {
		t.Fatal(err)
	}
	if placement.Status.Hostname == "" || (world.hostname != "" && placement.Status.Hostname != world.hostname) || placement.Status.Metro != "dfw" {
		t.Fatalf("placement status lacks hostname or metro: %+v", placement.Status)
	}
	return meta.IsStatusConditionTrue(placement.Status.Conditions, "Ready"), meta.IsStatusConditionTrue(gateway.Status.Conditions, "Ready")
}

func (world *demandWorld) requireReady(want bool, context string) {
	world.t.Helper()
	endpoint := world.endpoint()
	placement, gateway := world.gatewayReady()
	if endpoints.ServingReady(endpoint, world.clock, 5*time.Minute) != want || placement != want || gateway != want {
		world.t.Fatalf("%s: endpoint/placement/gateway ready = %v/%v/%v, want %v (%+v)", context, endpoints.ServingReady(endpoint, world.clock, 5*time.Minute), placement, gateway, want, endpoint.Status.Conditions)
	}
}

func (world *demandWorld) hubSecrets() []string {
	world.t.Helper()
	policy := unstructuredObject(demandPolicyGVK, endpoints.CellNamespace, world.name)
	if err := world.hubGet(policy); err != nil {
		world.t.Fatal(err)
	}
	selectors, _, _ := unstructured.NestedSlice(policy.Object, "spec", "resourceSelectors")
	var names []string
	for _, item := range selectors[1:] {
		names = append(names, item.(map[string]any)["name"].(string))
	}
	return names
}

func (world *demandWorld) serve() string {
	world.t.Helper()
	if _, gateway := world.gatewayReady(); gateway {
		world.t.Fatal("gateway ready before reservation")
	}
	world.sweep(2)
	world.hostname = world.endpoint().Spec.Hostname
	if !strings.HasSuffix(world.hostname, ".connect.example.test") {
		world.t.Fatal(world.hostname)
	}
	world.sweep(2)
	return world.issue()
}

func TestDemandGatewayServesOnlyOnReflectedEvidence(t *testing.T) {
	world := newDemandWorld(t)
	revision := world.serve()
	world.requireReady(false, "certificate issued but not delivered")
	world.sweep(1)
	// The Secret exists on the hub, but the request does not point at it
	// until Karmada has scheduled it to the request's cluster.
	if err := world.hubGet(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-" + revision}}); err != nil {
		t.Fatal("certificate not delivered to the hub", err)
	}
	if spec := world.request().Object["spec"].(map[string]any); spec["revision"] != nil || spec["certificateRef"] != nil {
		t.Fatalf("request pointed at an unscheduled Secret: %v", spec)
	}
	world.sweep(1)

	// Certificate requested and published through the hub, never a cell.
	endpoint := world.endpoint()
	secretName := world.name + "-" + revision
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: secretName}}
	if err := world.hubGet(secret); err != nil {
		t.Fatal("certificate not delivered to the hub", err)
	}
	if secret.Type != corev1.SecretTypeTLS || secret.Annotations["masque.galactic.datumapis.com/certificate-revision"] != revision || string(secret.Data[corev1.TLSCertKey]) != string(world.issued[revision]) || string(secret.Data[corev1.TLSPrivateKeyKey]) != string(world.issuedKeys[revision]) || len(secret.Data) != 2 {
		t.Fatalf("delivered Secret differs: %+v", secret.ObjectMeta)
	}
	if got := world.hubSecrets(); !slices.Equal(got, []string{secretName}) {
		t.Fatalf("policy does not place the Secret with the request: %v", got)
	}
	spec := world.request().Object["spec"].(map[string]any)
	if spec["revision"] != int64(1) || !reflect.DeepEqual(spec["certificateRef"], map[string]any{"name": secretName, "revision": revision}) {
		t.Fatalf("request not pointed at the certificate: %v", spec)
	}
	if endpoint.Status.Revision != 1 || endpoint.Status.CertificateRevision != revision {
		t.Fatalf("endpoint status %+v", endpoint.Status)
	}
	if records := world.records(); records["challenge"] != "CNAME token.delegation.example.test." || records["route-a"] != "" {
		t.Fatalf("records before serving: %v", records)
	}

	// Capacity alone, an older revision, or another certificate never
	// produce Ready or address records.
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.observe("Serving", "", func(evidence map[string]any) {
		evidence["serving"] = map[string]any{"revision": 1, "certificateRevision": strings.Repeat("b", 64)}
	})
	world.observe("Serving", "", func(evidence map[string]any) { evidence["sourceUID"] = "replayed" })
	world.sweep(3)
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("addresses published without serving evidence: %v", records)
	}
	world.requireReady(false, "no serving evidence")

	// Fresh reflected Serving for the current revision and certificate.
	world.observe("Serving", "", nil)
	if endpoint := world.endpoint(); endpoint.Spec.Assignment != world.assignment {
		t.Fatalf("assignment not persisted: %+v", endpoint.Spec.Assignment)
	}
	world.sweep(1)
	if records := world.records(); records["route-a"] != "A 192.0.2.10" || records["route-aaaa"] != "AAAA 2001:db8::10" {
		t.Fatalf("address records: %v", records)
	}
	world.requireReady(true, "serving")

	// Evidence that goes stale neither clears Ready nor touches DNS: once
	// programmed, an endpoint stays Ready, and a reflection gap is not a
	// not-serving report.
	world.clock = world.clock.Add(time.Minute)
	world.sweep(1)
	world.requireReady(true, "stale evidence")
	if records := world.records(); records["route-a"] == "" {
		t.Fatal("records withdrawn on a reflection gap")
	}
	world.clock = world.clock.Add(10 * time.Minute)
	world.sweep(1)
	if records := world.records(); records["route-a"] == "" {
		t.Fatal("records withdrawn on a long reflection gap")
	}
	world.observe("Serving", "", nil)
	world.requireReady(true, "serving resumed")

	// The member reporting not-serving for the current revision withdraws
	// the records once that persists past the withdrawal window.
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.requireReady(false, "member not serving")
	if records := world.records(); records["route-a"] == "" {
		t.Fatal("records withdrawn before the window")
	}
	for range 130 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
	}
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records kept after sustained not-serving reports: %v", records)
	}
	world.observe("Serving", "", nil)
	if records := world.records(); records["route-a"] != "A 192.0.2.10" {
		t.Fatalf("records not republished: %v", records)
	}
	world.requireReady(true, "serving after withdrawal")
}

func TestDemandGatewayRotationAndCleanup(t *testing.T) {
	world := newDemandWorld(t)
	first := world.serve()
	world.sweep(2)
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireReady(true, "first certificate")

	// Rotation: a new Secret and a higher revision; the old Secret stays
	// placed until the new revision is reflected as Serving.
	second := world.issue()
	world.sweep(2)
	oldName, newName := world.name+"-"+first, world.name+"-"+second
	spec := world.request().Object["spec"].(map[string]any)
	if spec["revision"] != int64(2) || spec["certificateRef"].(map[string]any)["name"] != newName {
		t.Fatalf("rotation did not advance the request: %v", spec)
	}
	world.requireReady(false, "rotation pending")
	world.observe("CapacityVerified", "CertificateMissing", nil)
	world.observe("Serving", "", func(evidence map[string]any) {
		evidence["revision"], evidence["certificateRef"] = 1, map[string]any{"name": oldName, "revision": first}
		evidence["serving"] = map[string]any{"revision": 1, "certificateRevision": first}
	})
	for _, name := range []string{oldName, newName} {
		if err := world.hubGet(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: name}}); err != nil {
			t.Fatalf("Secret %s missing during rotation: %v", name, err)
		}
	}
	if got := world.hubSecrets(); !slices.Equal(got, slices.Sorted(slices.Values([]string{oldName, newName}))) {
		t.Fatalf("policy during rotation: %v", got)
	}
	if records := world.records(); records["route-a"] == "" {
		t.Fatal("rotation withdrew DNS")
	}
	world.requireReady(false, "old revision serving")
	world.observe("Serving", "", nil)
	world.sweep(3)
	world.requireReady(true, "rotated")
	if err := world.hubGet(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: oldName}}); !apierrors.IsNotFound(err) {
		t.Fatal("superseded Secret not removed", err)
	}
	if got := world.hubSecrets(); !slices.Equal(got, []string{newName}) {
		t.Fatalf("policy after rotation: %v", got)
	}

	// Cleanup: disable first, wait for the member, then DNS, hub objects,
	// and the certificate last.
	if err := world.customer.Delete(world.ctx, world.gateway); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	spec = world.request().Object["spec"].(map[string]any)
	if spec["revision"] != int64(3) || spec["certificateRef"] != nil {
		t.Fatalf("cleanup did not disable the request first: %v", spec)
	}
	if records := world.records(); records["route-a"] == "" || len(world.deletions) != 0 {
		t.Fatalf("cleanup deleted before the member reported disabled: %v %v", records, world.deletions)
	}
	world.observe("CapacityVerified", "", nil)
	world.sweep(12)
	endpoint := world.endpoint()
	if endpoint.Spec.Lifecycle != "Retired" {
		t.Fatalf("not retired: %+v %v", endpoint.Status, world.deletions)
	}
	want := []string{"project/DNSRecordSet/" + world.name + "-route-a", "project/DNSRecordSet/" + world.name + "-route-aaaa", "hub/GatewayProvisioningRequest/" + world.name, "hub/Secret/" + newName, "hub/PropagationPolicy/" + world.name, "project/TLSCertificate/" + world.name, "project/DNSRecordSet/" + world.name + "-challenge"}
	if !slices.Equal(world.deletions, want) {
		t.Fatalf("cleanup order\n got %v\nwant %v", world.deletions, want)
	}

	// A retired, certified hostname is never reused.
	gateway := world.gateway.DeepCopy()
	gateway.ResourceVersion = ""
	if err := world.customer.Create(world.ctx, gateway); err != nil {
		t.Fatal(err)
	}
	if err := world.service.Sync(world.ctx, world.customer, "customer", gateway, map[string]string{"dfw": "dfw"}); err != nil {
		t.Fatal(err)
	}
	if endpoint := world.endpoint(); endpoint.Spec.Lifecycle != "Retired" {
		t.Fatal("retired hostname reactivated")
	}
	placement := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.placement), placement); err != nil {
		t.Fatal(err)
	}
	if condition := meta.FindStatusCondition(placement.Status.Conditions, "Ready"); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != "HostnameRetired" {
		t.Fatalf("placement condition %+v", placement.Status.Conditions)
	}
}

// servedWorld is a gateway whose first certificate the member reports
// Serving, with DNS published.
// TestDemandGatewayRequiresExternalReachability shows that member Serving
// reports alone never publish DNS or report Serving: the public path must
// also answer over both transports with the delivered certificate.
func TestDemandGatewayRequiresExternalReachability(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.unreachable = errors.New("UDP 443 filtered")
	world.observe("Serving", "", nil)
	world.sweep(1)
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("addresses published for an unreachable gateway: %v", records)
	}
	world.requireReady(false, "unreachable")
	if condition := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready"); condition == nil || condition.Reason != "Unreachable" {
		t.Fatalf("Ready condition = %+v, want reason Unreachable", condition)
	}
	// A failed check is retried after a pause, not on every sweep.
	checks := world.reachability
	world.report("Serving", "", nil)
	world.sweep(1)
	if world.reachability != checks {
		t.Fatalf("failed check repeated within the retry interval: %d checks, want %d", world.reachability, checks)
	}

	world.unreachable = nil
	world.clock = world.clock.Add(10 * time.Second)
	world.observe("Serving", "", nil)
	if records := world.records(); records["route-a"] != "A 192.0.2.10" || records["route-aaaa"] != "AAAA 2001:db8::10" {
		t.Fatalf("address records after a passed check: %v", records)
	}
	world.requireReady(true, "reachable")

	// A short failure of the controller's own path, after the gateway passed,
	// keeps it Ready: devices are not moved off a gateway they still reach.
	passed := world.clock
	world.unreachable = errors.New("UDP 443 filtered on the controller's egress")
	checks = world.reachability
	for world.clock.Sub(passed) < 90*time.Second {
		world.report("Serving", "", nil)
		world.sweep(1)
		world.requireReady(true, "short reachability failure after a pass")
	}
	if world.reachability-checks < 3 {
		t.Fatalf("failing check retried %d times in 90s, want it retried every 10s", world.reachability-checks)
	}
	world.unreachable = nil
	for range 12 {
		world.report("Serving", "", nil)
		world.sweep(1)
		world.requireReady(true, "recovered path")
	}

	// A path that stays broken clears Ready once no check has passed for two
	// minutes, but never withdraws the records on its own.
	world.unreachable = errors.New("certificate not publicly trusted")
	broke := world.clock
	ready := true
	for ready && world.clock.Sub(broke) < 3*time.Minute {
		world.report("Serving", "", nil)
		world.sweep(1)
		ready = endpoints.Ready(world.endpoint(), world.clock, 5*time.Minute)
	}
	if lapsed := world.clock.Sub(broke); ready || lapsed < 90*time.Second || lapsed > 2*time.Minute+5*time.Second {
		t.Fatalf("broken path cleared Ready after %s (ready=%v), want between 90s and two minutes after the last pass", lapsed, ready)
	}
	world.requireReady(false, "path broke")
	if condition := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready"); condition == nil || condition.Reason != "Unreachable" {
		t.Fatalf("Ready condition = %+v, want reason Unreachable", condition)
	}
	if records := world.records(); records["route-a"] == "" {
		t.Fatal("records withdrawn on a failed reachability check")
	}

	// Without a configured check, demand mode never reports Serving.
	world.unreachable = nil
	world.service.CheckReachability = nil
	world.clock = world.clock.Add(time.Minute)
	world.observe("Serving", "", nil)
	world.requireReady(false, "no reachability check")
}

func servedWorld(t *testing.T) (*demandWorld, string) {
	t.Helper()
	world := newDemandWorld(t)
	first := world.serve()
	world.sweep(2)
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireReady(true, "first certificate")
	return world, first
}

func (world *demandWorld) secretUID(name string) types.UID {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: name}}
	if err := world.hubGet(secret); apierrors.IsNotFound(err) {
		return ""
	} else if err != nil {
		world.t.Fatal(err)
	}
	return secret.UID
}

// A rotated Secret that Karmada schedules to another member is re-delivered,
// and the request is not moved to it, until it lands with the request.
func TestDemandRotationWaitsForSecretPlacement(t *testing.T) {
	world, first := servedWorld(t)
	second := world.issue()
	newName := world.name + "-" + second
	world.secretCluster[newName] = "cell-b"
	seen := map[types.UID]bool{}
	for range 8 {
		world.report("Serving", "", nil)
		world.sweep(1)
		if uid := world.secretUID(newName); uid != "" {
			seen[uid] = true
		}
		spec := world.request().Object["spec"].(map[string]any)
		if spec["revision"] != int64(1) || spec["certificateRef"].(map[string]any)["revision"] != first {
			t.Fatalf("request moved to a misplaced Secret: %v", spec)
		}
	}
	if len(seen) < 2 || !slices.Contains(world.deletions, "hub/Secret/"+newName) {
		t.Fatalf("misplaced Secret not re-delivered: %d incarnations, deletions %v", len(seen), world.deletions)
	}
	if records := world.records(); records["route-a"] != "A 192.0.2.10" {
		t.Fatalf("misplacement touched DNS: %v", records)
	}
	world.requireReady(true, "previous revision still serving")

	// The next re-delivery, after its backoff, lands with the request.
	delete(world.secretCluster, newName)
	world.clock = world.clock.Add(30 * time.Second)
	world.report("Serving", "", nil)
	world.sweep(3)
	spec := world.request().Object["spec"].(map[string]any)
	if spec["revision"] != int64(2) || spec["certificateRef"].(map[string]any)["name"] != newName {
		t.Fatalf("placed Secret not delivered: %v", spec)
	}
	world.observe("Serving", "", nil)
	world.sweep(3)
	world.requireReady(true, "rotated after re-delivery")
}

// A delivered Secret that later moves off the request's member reads as
// CertificateMissing there. That is re-delivered and never withdraws DNS,
// however long it lasts.
func TestDemandMisplacedSecretNeverWithdrawsDNS(t *testing.T) {
	world, _ := servedWorld(t)
	second := world.issue()
	world.sweep(2)
	newName := world.name + "-" + second
	if spec := world.request().Object["spec"].(map[string]any); spec["revision"] != int64(2) {
		t.Fatalf("rotation did not advance: %v", spec)
	}
	original := world.secretUID(newName)
	world.reschedule(newName, "cell-b")
	world.place()
	for range 130 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "CertificateMissing", nil)
		world.sweep(1)
	}
	if records := world.records(); records["route-a"] != "A 192.0.2.10" || records["route-aaaa"] != "AAAA 2001:db8::10" {
		t.Fatalf("misplaced Secret withdrew DNS: %v", records)
	}
	if uid := world.secretUID(newName); uid == original || !slices.Contains(world.deletions, "hub/Secret/"+newName) {
		t.Fatal("misplaced Secret not re-delivered")
	}
	// Re-delivery backs off (5s, 10s, 20s, 40s, 80s), so 130 seconds resend
	// the private key at most six times, not on every sweep.
	if resent := countOf(world.deletions, "hub/Secret/"+newName); resent < 2 || resent > 6 {
		t.Fatalf("misplaced Secret re-delivered %d times in 130s", resent)
	}
	if reason := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready").Reason; reason != "CertificatePlacementPending" {
		t.Fatalf("reason %s", reason)
	}

	// Back on the request's member, the new revision serves.
	delete(world.secretCluster, newName)
	world.sweep(3)
	world.observe("Serving", "", nil)
	world.sweep(3)
	world.requireReady(true, "serving after re-delivery")

	// A correctly placed Secret that the member still reports missing is a
	// real fault and withdraws DNS after the window.
	world.observe("CapacityVerified", "CertificateMissing", nil)
	for range 130 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "CertificateMissing", nil)
		world.sweep(1)
	}
	if records := world.records(); records["route-a"] != "" {
		t.Fatalf("placed but missing certificate kept DNS: %v", records)
	}
}

// Rotations the member never serves keep at most the served Secret, the
// current one and the newest candidate, far below the eight-selector cap.
func TestDemandUnservedRotationsPruneSecrets(t *testing.T) {
	world, first := servedWorld(t)
	servedName := world.name + "-" + first
	var newest string
	for round := range 10 {
		newest = world.name + "-" + world.issue()
		world.sweep(2)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
		got := world.hubSecrets()
		if len(got) > 3 || !slices.Contains(got, servedName) || !slices.Contains(got, newest) {
			t.Fatalf("round %d: policy Secrets %v", round, got)
		}
		spec := world.request().Object["spec"].(map[string]any)
		if spec["revision"] != int64(round+2) || spec["certificateRef"].(map[string]any)["name"] != newest {
			t.Fatalf("round %d: request %v", round, spec)
		}
	}
	if world.secretUID(servedName) == "" {
		t.Fatal("served Secret pruned")
	}
	world.place()
	world.observe("Serving", "", nil)
	world.sweep(3)
	world.requireReady(true, "newest serving")
	if got := world.hubSecrets(); !slices.Equal(got, []string{newest}) {
		t.Fatalf("policy after serving: %v", got)
	}
}

func countOf(values []string, want string) int {
	count := 0
	for _, value := range values {
		if value == want {
			count++
		}
	}
	return count
}
