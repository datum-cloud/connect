package endpoints

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	galactic "go.datum.net/galactic/api/v1alpha1"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// InstanceAck is one provider instance's report in MASQUEEndpoint
// status.instances, in Galactic's own type.
type InstanceAck = galactic.MASQUEEndpointInstanceStatus

// ProviderError is a provider instance that reports the Error state for the
// endpoint, with the message it gave. It is not pending: the provider tried
// and failed.
type ProviderError struct {
	Instance string
	Message  string
}

func (err *ProviderError) Error() string {
	if err.Message == "" {
		return fmt.Sprintf("provider instance %s reports an error", err.Instance)
	}
	return fmt.Sprintf("provider instance %s reports an error: %s", err.Instance, err.Message)
}

// providerPending describes an instance that has not acknowledged the
// current registration, with the provider's message when it gave one.
func providerPending(ack InstanceAck, summary string) error {
	if ack.Message == "" {
		return errors.New(summary)
	}
	return fmt.Errorf("%s: %s", summary, ack.Message)
}

// masqueEndpointSpec is the MASQUEEndpoint spec in Galactic's schema.
func masqueEndpointSpec(spec galactic.MASQUEEndpointSpec) map[string]any {
	converted, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&spec)
	if err != nil {
		// The spec holds only strings, an integer, a bool and a nested struct.
		panic(fmt.Sprintf("convert MASQUEEndpoint spec: %v", err))
	}
	return converted
}

func (d *KubernetesDriver) Applied(ctx context.Context, endpoint *connect.ConnectEndpoint, enabled bool) error {
	return d.applied(ctx, endpoint, endpoint, enabled)
}

func (d *KubernetesDriver) ServingView(ctx context.Context, desired *connect.ConnectEndpoint, previous bool) (*connect.ConnectEndpoint, error) {
	view := desired
	if previous {
		prior := desired.Status.PreviousServing
		if prior == nil || prior.Generation == 0 || prior.Generation != desired.Generation || desired.DeletionTimestamp != nil || desired.Spec.Lifecycle != "Active" || prior.Revision <= 0 || prior.Revision >= desired.Status.Revision || prior.CertificateRevision == "" || !prior.NotAfter.After(d.Now()) {
			return nil, fmt.Errorf("no eligible previous revision")
		}
		view = desired.DeepCopy()
		view.Status.Revision, view.Status.CertificateRevision, view.Status.NotAfter = prior.Revision, prior.CertificateRevision, &prior.NotAfter
	}
	return view, d.applied(ctx, desired, view, true)
}

func (d *KubernetesDriver) applied(ctx context.Context, desired, endpoint *connect.ConnectEndpoint, enabled bool) error {
	cell := d.Cells[endpoint.Spec.Assignment.Cell]
	if cell == nil {
		return fmt.Errorf("selected cell unavailable")
	}
	registration := object(registrationGVK, d.RuntimeNamespace, endpoint.Name)
	if err := cell.Get(ctx, client.ObjectKeyFromObject(registration), registration); err != nil {
		return err
	}
	revision, _, _ := unstructured.NestedInt64(registration.Object, "spec", "revision")
	delivered := desired
	if revision == endpoint.Status.Revision {
		delivered = endpoint
	}
	// A registration being deleted may still be disabled: retiring it is how
	// the cell agent's finalizer comes off, and on the hub the disabled
	// acknowledgments below remain the evidence that forwarding stopped.
	// Only serving requires a live registration.
	if revision != delivered.Status.Revision || (enabled && registration.GetDeletionTimestamp() != nil) {
		return fmt.Errorf("registration identity or revision not delivered")
	}
	for field, wanted := range map[string]string{"hostname": endpoint.Spec.Hostname, "provider": endpoint.Spec.Assignment.Provider} {
		actual, _, _ := unstructured.NestedString(registration.Object, "spec", field)
		if actual != wanted {
			return fmt.Errorf("registration scope differs")
		}
	}
	actualEnabled, _, _ := unstructured.NestedBool(registration.Object, "spec", "enabled")
	if actualEnabled != enabled {
		return fmt.Errorf("registration enable state differs")
	}
	if enabled {
		name, _, _ := unstructured.NestedString(registration.Object, "spec", "certificateRef", "name")
		certificate, _, _ := unstructured.NestedString(registration.Object, "spec", "certificateRef", "revision")
		if certificate != delivered.Status.CertificateRevision || name != SecretName(delivered) {
			return fmt.Errorf("registration certificate differs")
		}
	}
	entries, _, _ := unstructured.NestedSlice(registration.Object, "status", "instances")
	encoded, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	var acknowledgments []InstanceAck
	if err := json.Unmarshal(encoded, &acknowledgments); err != nil {
		return err
	}
	acks := map[string]InstanceAck{}
	for _, ack := range acknowledgments {
		if _, exists := acks[ack.InstanceName]; exists {
			return fmt.Errorf("duplicate instance acknowledgment")
		}
		acks[ack.InstanceName] = ack
	}
	evidence := func(instance *unstructured.Unstructured, lease *coordinationv1.Lease, now time.Time) (time.Time, error) {
		ack, exists := acks[instance.GetName()]
		// An acknowledgment older than the instance or its lease belongs to an
		// earlier incarnation. Its age is judged only on the managed path.
		if exists && d.Awaiting != nil {
			boundary := instance.GetCreationTimestamp().Time
			if lease.Spec.AcquireTime.After(boundary) {
				boundary = lease.Spec.AcquireTime.Time
			}
			if !ack.LastHeartbeatTime.After(boundary) {
				d.Awaiting(instance.GetName(), boundary)
			}
		}
		if !exists || !ack.LastHeartbeatTime.After(instance.GetCreationTimestamp().Time) || !ack.LastHeartbeatTime.After(lease.Spec.AcquireTime.Time) || (!d.TrustReportedState && (ack.LastHeartbeatTime.After(now.Add(providerClockSkew)) || now.Sub(ack.LastHeartbeatTime.Time) > heartbeatFreshness)) {
			return time.Time{}, fmt.Errorf("provider has not acknowledged current registration")
		}
		if !enabled {
			// The provider reports Error rather than Disabled when the
			// endpoint's fence or spec is invalid, and leaves appliedRevision
			// unset; forwardingStopped at the observed revision is then the
			// evidence that it no longer serves the endpoint. Disabled still
			// has to have applied the disabling revision.
			applied := ack.State == "Error" || (ack.State == "Disabled" && ack.AppliedRevision == delivered.Status.Revision)
			if ack.ObservedRevision != delivered.Status.Revision || !ack.ForwardingStopped || !applied {
				return time.Time{}, providerPending(ack, "provider forwarding has not stopped")
			}
			return ack.LastHeartbeatTime.Time, nil
		}
		// Only serving reports a provider Error: a disable acknowledged with
		// Error and forwardingStopped has completed above.
		if ack.State == "Error" && ack.ObservedRevision == delivered.Status.Revision {
			return time.Time{}, &ProviderError{Instance: ack.InstanceName, Message: ack.Message}
		}
		if !matchesRevision(ack, endpoint, delivered, enabled) {
			return time.Time{}, providerPending(ack, "provider has not acknowledged current registration")
		}
		if ack.State != "Applied" || ack.ForwardingStopped {
			return time.Time{}, providerPending(ack, "provider certificate not applied")
		}
		return ack.LastHeartbeatTime.Time, nil
	}
	if !enabled {
		// Disabling needs only every live provider instance to stop
		// forwarding; it must not wait on a Programmed listener or serving
		// backends, or a listener outage would strand the endpoint.
		if err := ValidateAssignment(endpoint.Spec.Assignment); err != nil {
			return err
		}
		return d.forwardingStopped(ctx, endpoint, evidence)
	}
	listener, err := d.listener(ctx, endpoint)
	if err != nil {
		return err
	}
	return d.verifyBackends(ctx, endpoint, listener, true, evidence)
}

// heartbeatFreshness is how old a provider's acknowledgment may be.
const heartbeatFreshness = 10 * time.Second

// providerClockSkew bounds how far a provider's heartbeat and lease
// timestamps may run ahead of this controller's clock. Providers stamp them
// with their own clocks, so a strict comparison rejects fresh evidence from a
// provider whose clock is slightly ahead.
const providerClockSkew = 2 * time.Second

// forwardingStopped verifies a disable: the assigned provider incarnation is
// still the one registered, every live instance passes evidence, and every
// backend the listener still reports belongs to one of those instances. Unlike
// verifyBackends it does not require the listener to be Programmed or any
// backend to serve.
func (d *KubernetesDriver) forwardingStopped(ctx context.Context, endpoint *connect.ConnectEndpoint, evidence func(*unstructured.Unstructured, *coordinationv1.Lease, time.Time) (time.Time, error)) error {
	assignment := endpoint.Spec.Assignment
	cell := d.Cells[assignment.Cell]
	provider := galacticObject("EdgeProvider", "", assignment.Provider)
	if err := cell.Get(ctx, client.ObjectKeyFromObject(provider), provider); err != nil {
		return err
	}
	if string(provider.GetUID()) != assignment.ProviderUID {
		return fmt.Errorf("provider incarnation differs")
	}
	fenced, _, err := d.providerInstances(ctx, endpoint, false, evidence)
	if err != nil {
		return err
	}
	ref := assignment.ListenerRef
	listener := galacticObject("EdgeListener", ref.Namespace, ref.Name)
	if err := cell.Get(ctx, client.ObjectKeyFromObject(listener), listener); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if string(listener.GetUID()) != ref.UID {
		return fmt.Errorf("listener incarnation differs")
	}
	backends, _, err := unstructured.NestedSlice(listener.Object, "status", "backends")
	if err != nil {
		return fmt.Errorf("invalid listener backend")
	}
	for _, entry := range backends {
		backend, ok := entry.(map[string]any)
		if !ok {
			return fmt.Errorf("invalid listener backend")
		}
		name, _, _ := unstructured.NestedString(backend, "attachment")
		parts := strings.Split(name, "/")
		if len(parts) != 2 || parts[0] != d.RuntimeNamespace || parts[1] == "" {
			return fmt.Errorf("invalid backend attachment identity")
		}
		attachment := galacticObject("EdgeAttachment", parts[0], parts[1])
		if err := cell.Get(ctx, client.ObjectKeyFromObject(attachment), attachment); err != nil {
			return err
		}
		instanceName, _, _ := unstructured.NestedString(attachment.Object, "spec", "instanceRef", "name")
		if _, exists := fenced[instanceName]; !exists {
			return fmt.Errorf("backend lacks fenced provider instance")
		}
	}
	return nil
}

// verifyBackends checks every live instance of the endpoint's provider and
// the listener's backends. When enabling, only serving backends are checked:
// during a provider rollout Galactic still lists draining and unallocated
// attachments. A disable still checks every backend.
func (d *KubernetesDriver) verifyBackends(ctx context.Context, endpoint *connect.ConnectEndpoint, listener *unstructured.Unstructured, enabling bool, evidence func(*unstructured.Unstructured, *coordinationv1.Lease, time.Time) (time.Time, error)) error {
	fenced, heartbeats, err := d.providerInstances(ctx, endpoint, enabling, evidence)
	if err != nil {
		return err
	}
	return d.listenerBackends(ctx, endpoint, listener, enabling, fenced, heartbeats)
}

// providerInstances checks every live instance of the endpoint's provider
// holds a fresh lease and passes evidence, and returns the fenced instances
// with the heartbeat evidence accepted for each. When enabling, an instance
// that is being deleted is no longer live and is skipped. A disable still
// checks every instance, so a terminating one has to show that forwarding
// stopped.
func (d *KubernetesDriver) providerInstances(ctx context.Context, endpoint *connect.ConnectEndpoint, enabling bool, evidence func(*unstructured.Unstructured, *coordinationv1.Lease, time.Time) (time.Time, error)) (map[string]unstructured.Unstructured, map[string]time.Time, error) {
	cell := d.Cells[endpoint.Spec.Assignment.Cell]
	heartbeats := map[string]time.Time{}
	instances := &unstructured.UnstructuredList{}
	instances.SetGroupVersionKind(schema.GroupVersionKind{Group: registrationGVK.Group, Version: registrationGVK.Version, Kind: "EdgeInstanceList"})
	if err := cell.List(ctx, instances, client.InNamespace(d.RuntimeNamespace)); err != nil {
		return nil, nil, err
	}
	relevant := 0
	fenced := map[string]unstructured.Unstructured{}
	for _, instance := range instances.Items {
		provider, _, _ := unstructured.NestedString(instance.Object, "spec", "providerRef", "name")
		if provider != endpoint.Spec.Assignment.Provider {
			continue
		}
		if enabling && instance.GetDeletionTimestamp() != nil {
			continue
		}
		relevant++
		podUID, _, _ := unstructured.NestedString(instance.Object, "spec", "podUID")
		created := instance.GetCreationTimestamp()
		if podUID == "" || instance.GetUID() == "" || instance.GetName() != "ei-"+podUID || created.IsZero() {
			return nil, nil, fmt.Errorf("invalid provider incarnation")
		}
		lease := &coordinationv1.Lease{}
		if err := cell.Get(ctx, client.ObjectKeyFromObject(&instance), lease); err != nil {
			return nil, nil, err
		}
		ownerMatches := false
		for _, owner := range lease.OwnerReferences {
			if owner.UID == instance.GetUID() && owner.Kind == "EdgeInstance" {
				ownerMatches = true
			}
		}
		now := d.Now()
		if lease.Spec.AcquireTime != nil && lease.Spec.AcquireTime.After(now.Add(providerClockSkew)) && d.WakeAt != nil {
			d.WakeAt(lease.Spec.AcquireTime.Add(-providerClockSkew))
		}
		if lease.Spec.AcquireTime == nil || lease.Spec.AcquireTime.IsZero() || lease.Spec.AcquireTime.After(now.Add(providerClockSkew)) || lease.DeletionTimestamp != nil {
			return nil, nil, fmt.Errorf("provider lease incarnation is not established")
		}
		renewStart, renewErr := strconv.ParseInt(lease.Annotations["galactic.datumapis.com/edge-renew-start"], 10, 64)
		_, sequenceErr := strconv.ParseUint(lease.Annotations["galactic.datumapis.com/edge-sequence"], 10, 64)
		released, releasedErr := strconv.ParseBool(lease.Annotations["galactic.datumapis.com/edge-released"])
		if lease.Labels["galactic.datumapis.com/edge-provider"] != provider || renewErr != nil || renewStart < 0 || sequenceErr != nil || releasedErr != nil || released || lease.Spec.LeaseDurationSeconds == nil || *lease.Spec.LeaseDurationSeconds <= 0 || (lease.Spec.LeaseTransitions != nil && *lease.Spec.LeaseTransitions < 0) || (lease.Spec.RenewTime != nil && lease.Spec.RenewTime.Before(lease.Spec.AcquireTime)) {
			return nil, nil, fmt.Errorf("provider lease record is invalid")
		}
		if !ownerMatches || lease.UID == "" || lease.Annotations["galactic.datumapis.com/edge-pod-uid"] != podUID || lease.Annotations["galactic.datumapis.com/edge-released"] == "true" || lease.Spec.RenewTime == nil || lease.Spec.LeaseDurationSeconds == nil || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" || (!d.TrustReportedState && lease.Spec.RenewTime.After(now.Add(providerClockSkew))) {
			return nil, nil, fmt.Errorf("provider membership is not fresh")
		}
		if !now.Before(lease.Spec.RenewTime.Add(time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second)) {
			// Only a renewal can end this, and it is renewal-only noise to the
			// watch unless the round says it waits for one.
			if d.AwaitingRenewal != nil {
				d.AwaitingRenewal(instance.GetName(), lease.Spec.RenewTime.Time)
			}
			return nil, nil, fmt.Errorf("provider membership is not fresh")
		}
		// Nothing changes when a lease runs out, so a provider that hangs or
		// loses its node is only noticed by waking once at the deadline. A
		// renewal that lands first just moves the next wake; the wake only
		// re-reads the cache.
		if d.WakeAt != nil {
			d.WakeAt(lease.Spec.RenewTime.Add(time.Duration(*lease.Spec.LeaseDurationSeconds)*time.Second + providerClockSkew))
		}
		stamp, err := evidence(&instance, lease, now)
		if err != nil {
			return nil, nil, err
		}
		heartbeats[instance.GetName()] = stamp
		fenced[instance.GetName()] = instance
	}
	if relevant == 0 {
		return nil, nil, fmt.Errorf("no relevant provider instances")
	}
	return fenced, heartbeats, nil
}

func matchesRevision(ack InstanceAck, view, delivered *connect.ConnectEndpoint, enabled bool) bool {
	if ack.ObservedRevision != view.Status.Revision && ack.ObservedRevision != delivered.Status.Revision || ack.ObservedRevision < ack.AppliedRevision {
		return false
	}
	for _, candidate := range []*connect.ConnectEndpoint{view, delivered} {
		if ack.AppliedRevision == candidate.Status.Revision && (!enabled || ack.AppliedCertificateRevision == candidate.Status.CertificateRevision) {
			return true
		}
	}
	return false
}

type ProbeReport struct {
	PreviousRevision            int64                      `json:"previousRevision,omitempty"`
	PreviousCertificateRevision string                     `json:"previousCertificateRevision,omitempty"`
	AddressChecks               []AddressCheck             `json:"addressChecks"`
	EndpointUID                 string                     `json:"endpointUID"`
	Assignment                  connect.EndpointAssignment `json:"assignment"`
	Listener                    ListenerObservation        `json:"listener"`
	Kind                        string                     `json:"kind"`
	EndpointRef                 ProbeEndpointReference     `json:"endpointRef"`
	Hostname                    string                     `json:"hostname"`
	Revision                    int64                      `json:"revision"`
	CertificateRevision         string                     `json:"certificateRevision"`
	Cell                        string                     `json:"cell"`
	CheckedAt                   time.Time                  `json:"checkedAt"`
	HTTP3                       bool                       `json:"h3"`
	HTTP2                       bool                       `json:"h2"`
	DNS                         bool                       `json:"dns"`
}

type AddressCheck struct {
	Address string `json:"address"`
	Family  string `json:"family"`
	HTTP3   bool   `json:"h3"`
	HTTP2   bool   `json:"h2"`
}

func VerifiedAddressChecks(addresses connect.EndpointAddresses) []AddressCheck {
	checks := []AddressCheck{}
	if addresses.IPv4 != "" {
		checks = append(checks, AddressCheck{Address: addresses.IPv4, Family: "IPv4", HTTP3: true, HTTP2: true})
	}
	if addresses.IPv6 != "" {
		checks = append(checks, AddressCheck{Address: addresses.IPv6, Family: "IPv6", HTTP3: true, HTTP2: true})
	}
	return checks
}

func validAddressChecks(checks []AddressCheck, addresses connect.EndpointAddresses) bool {
	expected := VerifiedAddressChecks(addresses)
	if len(checks) != len(expected) || len(expected) == 0 {
		return false
	}
	seen := map[AddressCheck]bool{}
	for _, check := range checks {
		if seen[check] {
			return false
		}
		seen[check] = true
	}
	for _, check := range expected {
		if !seen[check] {
			return false
		}
	}
	return true
}

type ProbeEndpointReference struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func HTTPProbe(baseURL, runtimeNamespace string, httpClient *http.Client, now func() time.Time) (func(context.Context, *connect.ConnectEndpoint, ListenerObservation, bool) error, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil || runtimeNamespace == "" || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("probe URL must be trusted HTTPS endpoint")
	}
	return func(ctx context.Context, endpoint *connect.ConnectEndpoint, listener ListenerObservation, previous bool) error {
		path := baseURL + "/" + url.PathEscape(runtimeNamespace) + "/" + url.PathEscape(endpoint.Name)
		if previous {
			path += "/previous"
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		response, err := httpClient.Do(request)
		if err != nil {
			return fmt.Errorf("external probe unavailable")
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("external probe failed")
		}
		var report ProbeReport
		if err := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&report); err != nil {
			return fmt.Errorf("invalid probe response")
		}
		if previous {
			prior := endpoint.Status.PreviousServing
			if prior == nil || report.PreviousRevision != prior.Revision || report.PreviousCertificateRevision != prior.CertificateRevision {
				return fmt.Errorf("external continuity evidence differs")
			}
		} else if report.PreviousRevision != 0 || report.PreviousCertificateRevision != "" {
			return fmt.Errorf("continuity evidence cannot establish readiness")
		}
		if !validAddressChecks(report.AddressChecks, endpoint.Spec.Assignment.Addresses) || report.Kind != "ListenerReachability" || report.EndpointUID != string(endpoint.UID) || report.Assignment != endpoint.Spec.Assignment || report.Listener != listener || listener.UID != endpoint.Spec.Assignment.ListenerRef.UID || listener.Generation <= 0 || listener.ResourceVersion == "" {
			return fmt.Errorf("external listener evidence differs")
		}
		if report.EndpointRef.Namespace != runtimeNamespace || report.EndpointRef.Name != endpoint.Name || report.Hostname != endpoint.Spec.Hostname || report.Revision != endpoint.Status.Revision || report.CertificateRevision != endpoint.Status.CertificateRevision || report.Cell != endpoint.Spec.Assignment.Cell || report.CheckedAt.After(now()) || now().Sub(report.CheckedAt) > 10*time.Second || !report.HTTP3 || !report.HTTP2 || !report.DNS {
			return fmt.Errorf("external verification incomplete or stale")
		}
		return nil
	}, nil
}
