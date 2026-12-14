package endpoints

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

type agentFixture struct {
	t       *testing.T
	now     time.Time
	cell    client.Client
	request *unstructured.Unstructured
	config  Capacity
}

func newAgentFixture(t *testing.T, keepForeignEndpoint bool) *agentFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	endpoint := endpointFixture()
	endpoint.Name = "ce-" + strings.Repeat("a", 40)
	cell, registration := membershipFixtureInNamespace(t, endpoint, now, CellNamespace)
	if !keepForeignEndpoint {
		if err := cell.Delete(t.Context(), registration); err != nil {
			t.Fatal(err)
		}
	}
	request := object(demandGVK, CellNamespace, endpoint.Name)
	request.SetUID("member-request")
	request.SetGeneration(1)
	request.SetCreationTimestamp(metav1.NewTime(now.Add(-time.Minute)))
	request.Object["spec"] = map[string]any{"location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname}
	if err := cell.Create(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	return &agentFixture{t: t, now: now, cell: cell, request: request, config: Capacity{Metro: endpoint.Spec.Metro, Assignment: endpoint.Spec.Assignment}}
}

// deliver stores a valid certificate for hostname and points the request at it.
func (f *agentFixture) deliver(revision int64, hostname string) string {
	f.t.Helper()
	secret, digest := tlsFixture(f.t, hostname, f.now)
	f.store(secret, digest, digest)
	f.point(revision, digest)
	return digest
}

func (f *agentFixture) store(secret *corev1.Secret, nameRevision, annotation string) {
	f.t.Helper()
	secret.Name, secret.Namespace = DemandSecretName(f.request.GetName(), nameRevision), CellNamespace
	secret.Annotations = map[string]string{certificateRevisionAnnotation: annotation}
	if err := f.cell.Create(f.t.Context(), secret); err != nil {
		f.t.Fatal(err)
	}
}

func (f *agentFixture) point(revision int64, digest string) {
	f.t.Helper()
	f.get(f.request)
	spec := f.request.Object["spec"].(map[string]any)
	spec["revision"] = revision
	if digest == "" {
		delete(spec, "certificateRef")
	} else {
		spec["certificateRef"] = map[string]any{"name": DemandSecretName(f.request.GetName(), digest), "revision": digest}
	}
	if err := f.cell.Update(f.t.Context(), f.request); err != nil {
		f.t.Fatal(err)
	}
}

func (f *agentFixture) get(resource client.Object) {
	f.t.Helper()
	if err := f.cell.Get(f.t.Context(), client.ObjectKeyFromObject(resource), resource); err != nil {
		f.t.Fatal(err)
	}
}

func (f *agentFixture) round() error {
	f.t.Helper()
	return reconcileCell(f.t.Context(), f.cell, f.config, func() time.Time { return f.now })
}

func (f *agentFixture) status() map[string]any {
	f.t.Helper()
	f.get(f.request)
	status, _ := f.request.Object["status"].(map[string]any)
	return status
}

func (f *agentFixture) endpoint() *unstructured.Unstructured {
	f.t.Helper()
	endpoint := object(registrationGVK, CellNamespace, f.request.GetName())
	if err := f.cell.Get(f.t.Context(), client.ObjectKeyFromObject(endpoint), endpoint); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		f.t.Fatal(err)
	}
	return endpoint
}

// acknowledge simulates the MASQUE provider reporting one live instance.
func (f *agentFixture) acknowledge(revision int64, certificate, state string, heartbeat time.Time) {
	f.t.Helper()
	endpoint := f.endpoint()
	instance := map[string]any{"instanceName": "ei-pod-a", "observedRevision": revision, "appliedRevision": revision, "appliedCertificateRevision": certificate, "state": state, "forwardingStopped": state == "Disabled", "lastHeartbeatTime": heartbeat.Format(time.RFC3339)}
	if err := unstructured.SetNestedSlice(endpoint.Object, []any{instance}, "status", "instances"); err != nil {
		f.t.Fatal(err)
	}
	if err := f.cell.Update(f.t.Context(), endpoint); err != nil {
		f.t.Fatal(err)
	}
}

func (f *agentFixture) expectPhase(phase, reason string) map[string]any {
	f.t.Helper()
	status := f.status()
	if status["phase"] != phase || status["observedRequestUID"] != "member-request" || (reason == "" && status["reason"] != nil) || (reason != "" && status["reason"] != reason) {
		f.t.Fatalf("want %s/%s, got %v", phase, reason, status)
	}
	if (phase == "Serving") != (status["serving"] != nil) || (phase == "Pending") != (status["capacity"] == nil) {
		f.t.Fatalf("evidence does not match phase: %v", status)
	}
	return status
}

func TestCellAgentCapacityOnlyRequestUnchanged(t *testing.T) {
	f := newAgentFixture(t, false)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	status := f.expectPhase("CapacityVerified", "")
	if len(status) != 5 {
		t.Fatalf("capacity-only status gained fields: %v", status)
	}
	if f.endpoint() != nil {
		t.Fatal("capacity-only request created an endpoint")
	}
}

func TestCellAgentRefusesUnverifiedCertificate(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(*agentFixture)
		reason string
	}{
		"secret missing": {func(f *agentFixture) { f.point(1, strings.Repeat("b", 64)) }, ReasonCertificateMissing},
		"wrong SAN": {func(f *agentFixture) {
			f.deliver(1, "other.connect.example.test")
		}, ReasonCertificateInvalid},
		"wrong digest": {func(f *agentFixture) {
			secret, _ := tlsFixture(t, "endpoint.connect.example.test", f.now)
			claimed := strings.Repeat("c", 64)
			f.store(secret, claimed, claimed)
			f.point(1, claimed)
		}, ReasonCertificateInvalid},
		"revision annotation differs": {func(f *agentFixture) {
			secret, digest := tlsFixture(t, "endpoint.connect.example.test", f.now)
			f.store(secret, digest, strings.Repeat("d", 64))
			f.point(1, digest)
		}, ReasonCertificateInvalid},
		"not a TLS Secret": {func(f *agentFixture) {
			secret, digest := tlsFixture(t, "endpoint.connect.example.test", f.now)
			secret.Type = corev1.SecretTypeOpaque
			f.store(secret, digest, digest)
			f.point(1, digest)
		}, ReasonCertificateInvalid},
		"name outside convention": {func(f *agentFixture) {
			digest := f.deliver(1, "endpoint.connect.example.test")
			f.get(f.request)
			f.request.Object["spec"].(map[string]any)["certificateRef"].(map[string]any)["name"] = "shared-" + digest
			if err := f.cell.Update(t.Context(), f.request); err != nil {
				t.Fatal(err)
			}
		}, ReasonCertificateRefInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAgentFixture(t, false)
			tc.setup(f)
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			f.expectPhase("CapacityVerified", tc.reason)
			if f.endpoint() != nil {
				t.Fatal("endpoint created for unverified certificate")
			}
		})
	}
}

func TestCellAgentServesOnlyAcknowledgedRevision(t *testing.T) {
	f := newAgentFixture(t, false)
	digest := f.deliver(1, "endpoint.connect.example.test")
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonProviderPending)
	endpoint := f.endpoint()
	owner := metav1.GetControllerOf(endpoint)
	spec := endpoint.Object["spec"].(map[string]any)
	if owner == nil || owner.UID != "member-request" || owner.Kind != "GatewayProvisioningRequest" || spec["enabled"] != true || spec["revision"] != int64(1) || spec["hostname"] != "endpoint.connect.example.test" || spec["provider"] != "shared" || spec["certificateRef"].(map[string]any)["revision"] != digest || spec["certificateRef"].(map[string]any)["name"] != DemandSecretName(f.request.GetName(), digest) || len(endpoint.GetFinalizers()) != 1 {
		t.Fatalf("endpoint: %v", endpoint.Object)
	}

	// A provider-side default must not read as drift.
	_ = unstructured.SetNestedField(endpoint.Object, "default", "spec", "mode")
	if err := f.cell.Update(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	f.acknowledge(1, digest, "Applied", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	status := f.expectPhase("Serving", "")
	if served := status["serving"].(map[string]any); served["revision"] != int64(1) || served["certificateRevision"] != digest {
		t.Fatalf("served evidence: %v", served)
	}

	f.acknowledge(1, digest, "Applied", f.now.Add(-30*time.Second))
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonProviderPending)
}

func TestCellAgentDoesNotAdoptForeignEndpoint(t *testing.T) {
	for name, owner := range map[string][]metav1.OwnerReference{
		"unowned":              nil,
		"previous request":     {{APIVersion: demandGVK.GroupVersion().String(), Kind: demandGVK.Kind, Name: "ce-" + strings.Repeat("a", 40), UID: "replaced-request", Controller: new(true)}},
		"other controller":     {{APIVersion: "apps/v1", Kind: "Deployment", Name: "other", UID: "member-request", Controller: new(true)}},
		"owner not controller": {{APIVersion: demandGVK.GroupVersion().String(), Kind: demandGVK.Kind, Name: "ce-" + strings.Repeat("a", 40), UID: "member-request"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAgentFixture(t, true)
			foreign := f.endpoint()
			foreign.SetOwnerReferences(owner)
			if err := f.cell.Update(t.Context(), foreign); err != nil {
				t.Fatal(err)
			}
			f.get(foreign)
			f.deliver(9, "endpoint.connect.example.test")
			_ = f.round()
			f.expectPhase("CapacityVerified", ReasonEndpointConflict)
			after := f.endpoint()
			if after.GetResourceVersion() != foreign.GetResourceVersion() && name != "previous request" {
				t.Fatalf("foreign endpoint modified: %v", after.Object)
			}
			if enabled, _, _ := unstructured.NestedBool(after.Object, "spec", "enabled"); name == "previous request" && enabled {
				t.Fatal("endpoint of a replaced request left enabled")
			}
		})
	}
}

func TestCellAgentRotationFollowsAcknowledgement(t *testing.T) {
	f := newAgentFixture(t, false)
	first := f.deliver(1, "endpoint.connect.example.test")
	_ = f.round()
	f.acknowledge(1, first, "Applied", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("Serving", "")

	second := f.deliver(2, "endpoint.connect.example.test")
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonProviderPending)
	spec := f.endpoint().Object["spec"].(map[string]any)
	if spec["revision"] != int64(2) || spec["certificateRef"].(map[string]any)["revision"] != second || spec["enabled"] != true {
		t.Fatalf("endpoint not rotated: %v", spec)
	}

	f.acknowledge(2, first, "Applied", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonProviderPending)

	f.acknowledge(2, second, "Applied", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	if served := f.expectPhase("Serving", "")["serving"].(map[string]any); served["revision"] != int64(2) || served["certificateRevision"] != second {
		t.Fatalf("served evidence: %v", served)
	}
}

func TestCellAgentDisablesBeforeRemoval(t *testing.T) {
	for _, withdraw := range []string{"certificateRef removed", "request deleted"} {
		t.Run(withdraw, func(t *testing.T) {
			f := newAgentFixture(t, false)
			digest := f.deliver(1, "endpoint.connect.example.test")
			_ = f.round()
			f.acknowledge(1, digest, "Applied", f.now)
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			f.expectPhase("Serving", "")
			if withdraw == "request deleted" {
				if err := f.cell.Delete(t.Context(), f.request); err != nil {
					t.Fatal(err)
				}
			} else {
				f.point(3, "")
			}
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			wantRevision := int64(3)
			if withdraw == "request deleted" {
				wantRevision = 2
			} else {
				f.expectPhase("CapacityVerified", "")
			}
			spec := f.endpoint().Object["spec"].(map[string]any)
			if spec["enabled"] != false || spec["revision"] != wantRevision {
				t.Fatalf("endpoint not disabled first: %v", spec)
			}
			if err := f.round(); err == nil || f.endpoint() == nil {
				t.Fatal("endpoint removed before the provider stopped forwarding")
			}
			f.acknowledge(wantRevision, digest, "Disabled", f.now)
			guarded := false
			f.cell = interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{Delete: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				pre := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
				guarded = pre != nil && pre.UID != nil && *pre.UID == obj.GetUID() && pre.ResourceVersion != nil && *pre.ResourceVersion != ""
				return target.Delete(ctx, obj, opts...)
			}})
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			if f.endpoint() != nil {
				t.Fatal("disabled endpoint not removed")
			}
			if !guarded {
				t.Fatal("endpoint delete lacks UID and resourceVersion preconditions")
			}
		})
	}
}

// report simulates the provider's acknowledgment from one live instance with
// an explicit state, forwarding flag and applied revision.
func (f *agentFixture) report(observed, applied int64, state string, stopped bool) {
	f.t.Helper()
	endpoint := f.endpoint()
	instance := map[string]any{"instanceName": "ei-pod-a", "observedRevision": observed, "appliedRevision": applied, "appliedCertificateRevision": "", "state": state, "forwardingStopped": stopped, "lastHeartbeatTime": f.now.Format(time.RFC3339)}
	if err := unstructured.SetNestedSlice(endpoint.Object, []any{instance}, "status", "instances"); err != nil {
		f.t.Fatal(err)
	}
	if err := f.cell.Update(f.t.Context(), endpoint); err != nil {
		f.t.Fatal(err)
	}
}

func TestCellAgentReleasesDeletingEndpoint(t *testing.T) {
	for _, scenario := range []string{"disabled", "provider error", "listener not programmed", "stray backend"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAgentFixture(t, false)
			digest := f.deliver(1, "endpoint.connect.example.test")
			_ = f.round()
			f.acknowledge(1, digest, "Applied", f.now)
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			f.expectPhase("Serving", "")

			// The hub deletes the request and garbage collection marks the
			// owned endpoint for deletion; the finalizer holds it.
			if err := f.cell.Delete(t.Context(), f.request); err != nil {
				t.Fatal(err)
			}
			if err := f.cell.Delete(t.Context(), f.endpoint()); err != nil {
				t.Fatal(err)
			}
			if endpoint := f.endpoint(); endpoint == nil || endpoint.GetDeletionTimestamp() == nil {
				t.Fatalf("endpoint not held for disable: %v", endpoint)
			}
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			spec := f.endpoint().Object["spec"].(map[string]any)
			if spec["enabled"] != false || spec["revision"] != int64(2) {
				t.Fatalf("deleting endpoint not disabled first: %v", spec)
			}
			if err := f.round(); err == nil || f.endpoint() == nil {
				t.Fatal("endpoint released before the provider stopped forwarding")
			}

			switch scenario {
			case "disabled":
				f.report(2, 1, "Disabled", true)
				if err := f.round(); err == nil || f.endpoint() == nil {
					t.Fatal("endpoint released before the provider applied the disabled revision")
				}
				f.report(2, 2, "Disabled", true)
			case "stray backend":
				// The listener still routes to an attachment whose instance is
				// not a fenced instance of the provider.
				attachment := galacticObject("EdgeAttachment", CellNamespace, "ingress-pod-a")
				f.get(attachment)
				_ = unstructured.SetNestedField(attachment.Object, "ei-pod-b", "spec", "instanceRef", "name")
				if err := f.cell.Update(t.Context(), attachment); err != nil {
					t.Fatal(err)
				}
				f.report(2, 2, "Disabled", true)
				if err := f.round(); err == nil || f.endpoint() == nil {
					t.Fatal("endpoint released while an unfenced backend may still forward")
				}
				_ = unstructured.SetNestedField(attachment.Object, "ei-pod-a", "spec", "instanceRef", "name")
				if err := f.cell.Update(t.Context(), attachment); err != nil {
					t.Fatal(err)
				}
			case "provider error":
				// An invalid fence or spec: the provider reports Error, stops
				// forwarding and leaves appliedRevision unset.
				f.report(2, 0, "Error", false)
				if err := f.round(); err == nil || f.endpoint() == nil {
					t.Fatal("endpoint released while the provider still forwards")
				}
				f.report(1, 0, "Error", true)
				if err := f.round(); err == nil || f.endpoint() == nil {
					t.Fatal("endpoint released on a stale revision")
				}
				f.report(2, 0, "Error", true)
			case "listener not programmed":
				listener := galacticObject("EdgeListener", f.config.Assignment.ListenerRef.Namespace, f.config.Assignment.ListenerRef.Name)
				f.get(listener)
				listener.Object["status"] = map[string]any{"observedGeneration": int64(1), "conditions": listenerConditions("Accepted")}
				if err := f.cell.Update(t.Context(), listener); err != nil {
					t.Fatal(err)
				}
				f.report(2, 2, "Disabled", true)
			}
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			if endpoint := f.endpoint(); endpoint != nil {
				t.Fatalf("deleting endpoint not released: %v", endpoint.GetFinalizers())
			}
		})
	}
}

// With a serving namespace the agent reads the request's Secret there, and
// not from the cell namespace; without one it reads the cell namespace.
func TestCellAgentReadsCertificateFromServingNamespace(t *testing.T) {
	for name, test := range map[string]struct {
		configured string
		stored     string
		want       string
	}{
		"unset, cell namespace":           {"", CellNamespace, ""},
		"unset, serving namespace":        {"", "masque-certificates", ReasonCertificateMissing},
		"set, serving namespace":          {"masque-certificates", "masque-certificates", ""},
		"set, old copy in cell namespace": {"masque-certificates", CellNamespace, ReasonCertificateMissing},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAgentFixture(t, false)
			f.config.ServingCertificateNamespace = test.configured
			secret, digest := tlsFixture(t, f.request.Object["spec"].(map[string]any)["hostname"].(string), f.now)
			secret.Name, secret.Namespace = DemandSecretName(f.request.GetName(), digest), test.stored
			secret.Annotations = map[string]string{certificateRevisionAnnotation: digest}
			if err := f.cell.Create(t.Context(), secret); err != nil {
				t.Fatal(err)
			}
			f.point(1, digest)
			if err := f.round(); err != nil {
				t.Fatal(err)
			}
			if reason, _ := f.status()["reason"].(string); test.want != "" && reason != test.want || test.want == "" && reason == ReasonCertificateMissing {
				t.Fatalf("reason = %q, want %q", reason, test.want)
			}
		})
	}
}

// The agent's cache and its permission check follow the serving namespace.
func TestCellAgentSecretAccessFollowsServingNamespace(t *testing.T) {
	assignment := newAgentFixture(t, false).config.Assignment
	options := CellCacheOptionsFor(assignment, "masque-certificates")
	for object, by := range options.ByObject {
		if _, secret := object.(*corev1.Secret); secret {
			if _, ok := by.Namespaces["masque-certificates"]; !ok || len(by.Namespaces) != 1 || by.Namespaces["masque-certificates"].LabelSelector == nil {
				t.Fatalf("Secret cache namespaces: %v", by.Namespaces)
			}
		}
	}
	secrets := map[string]int{}
	for _, access := range RequiredAccessFor(assignment, "", "masque-certificates") {
		if access.Resource == "secrets" {
			secrets[access.Namespace+" "+access.Verb]++
		}
	}
	if len(secrets) != 3 || secrets["masque-certificates get"] != 1 || secrets["masque-certificates list"] != 1 || secrets["masque-certificates watch"] != 1 {
		t.Fatalf("Secret access: %v", secrets)
	}
}
