package endpoints

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type ListenerObservation struct {
	UID             string `json:"uid"`
	Generation      int64  `json:"generation"`
	ResourceVersion string `json:"resourceVersion"`
}

func PublicAddresses(addresses connect.EndpointAddresses) ([]string, error) {
	result := []string{}
	for _, family := range []struct {
		value string
		ipv4  bool
	}{{addresses.IPv4, true}, {addresses.IPv6, false}} {
		if family.value == "" {
			continue
		}
		address, err := netip.ParseAddr(family.value)
		if err != nil || address.Zone() != "" || address.Is4In6() || address.Is4() != family.ipv4 || address.String() != family.value || !address.IsGlobalUnicast() {
			return nil, fmt.Errorf("invalid canonical listener address family")
		}
		result = append(result, family.value)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("listener addresses required")
	}
	return result, nil
}

func MatchPublicAddresses(actual []string, expected connect.EndpointAddresses) error {
	addresses, err := PublicAddresses(expected)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, value := range actual {
		address, err := netip.ParseAddr(value)
		if err != nil || address.Zone() != "" || address.Is4In6() || (address.String() != expected.IPv4 && address.String() != expected.IPv6) {
			return fmt.Errorf("DNS address outside selected listener VIPs")
		}
		seen[address.String()] = true
	}
	if len(seen) != len(addresses) {
		return fmt.Errorf("DNS missing selected listener address family")
	}
	return nil
}

// AdvertisedTransports is the HTTP versions a client may use to reach the
// assignment's listener: h3 over its UDP port and h2 over its TCP port.
// Galactic serves HTTP/2 only on a listener with a TCP port.
func AdvertisedTransports(listener connect.EndpointListenerReference) []string {
	transports := []string{}
	if listener.UDPBackendPort > 0 {
		transports = append(transports, "h3")
	}
	if listener.TCPBackendPort > 0 {
		transports = append(transports, "h2")
	}
	return transports
}

func ValidateAssignment(assignment connect.EndpointAssignment) error {
	listener := assignment.ListenerRef
	service := listener.ServiceRef
	for _, name := range []string{assignment.Cell, assignment.Provider, assignment.Frontend, listener.Name, service.Name} {
		if name == "" || len(validation.IsDNS1123Subdomain(name)) != 0 {
			return fmt.Errorf("invalid listener assignment name")
		}
	}
	for _, namespace := range []string{listener.Namespace, service.Namespace} {
		if namespace == "" || len(validation.IsDNS1123Label(namespace)) != 0 {
			return fmt.Errorf("invalid listener namespace")
		}
	}
	if assignment.ProviderUID == "" || listener.UID == "" || service.UID == "" || listener.TCPBackendPort < 1 || listener.TCPBackendPort > 65535 || listener.UDPBackendPort < 1 || listener.UDPBackendPort > 65535 {
		return fmt.Errorf("listener incarnation and backend ports required")
	}
	_, err := PublicAddresses(assignment.Addresses)
	return err
}

func galacticObject(kind, namespace, name string) *unstructured.Unstructured {
	return object(schema.GroupVersionKind{Group: registrationGVK.Group, Version: registrationGVK.Version, Kind: kind}, namespace, name)
}

func currentConditions(resource *unstructured.Unstructured, types ...string) bool {
	entries, found, err := unstructured.NestedSlice(resource.Object, "status", "conditions")
	if err != nil || !found || resource.GetGeneration() <= 0 {
		return false
	}
	encoded, err := json.Marshal(entries)
	if err != nil {
		return false
	}
	var conditions []metav1.Condition
	if json.Unmarshal(encoded, &conditions) != nil {
		return false
	}
	for _, conditionType := range types {
		matches := 0
		for _, condition := range conditions {
			if condition.Type == conditionType {
				if condition.Status != metav1.ConditionTrue || condition.ObservedGeneration != resource.GetGeneration() {
					return false
				}
				matches++
			}
		}
		if matches != 1 {
			return false
		}
	}
	return true
}

// programmedAttachment reports whether the attachment's host link is
// programmed. Galactic's node agent rewrites Programmed on every pass and
// never sets observedGeneration, so an unset generation is accepted here; a
// set one must still match. The attachment spec is immutable, so freshness
// comes from the provider turning Ready False when Programmed or the host
// link identity changes, and from the heartbeat check on the incarnation.
func programmedAttachment(attachment *unstructured.Unstructured) bool {
	entries, _, err := unstructured.NestedSlice(attachment.Object, "status", "conditions")
	if err != nil || attachment.GetGeneration() <= 0 {
		return false
	}
	matches := 0
	for _, entry := range entries {
		condition, ok := entry.(map[string]any)
		if !ok || condition["type"] != "Programmed" {
			continue
		}
		observed, found, err := unstructured.NestedInt64(condition, "observedGeneration")
		if condition["status"] != string(metav1.ConditionTrue) || err != nil || (found && observed != 0 && observed != attachment.GetGeneration()) {
			return false
		}
		matches++
	}
	return matches == 1
}

func (d *KubernetesDriver) listener(ctx context.Context, endpoint *connect.ConnectEndpoint) (*unstructured.Unstructured, error) {
	assignment := endpoint.Spec.Assignment
	if err := ValidateAssignment(assignment); err != nil {
		return nil, err
	}
	cell := d.Cells[assignment.Cell]
	if cell == nil {
		return nil, fmt.Errorf("selected cell unavailable")
	}
	ref := assignment.ListenerRef
	provider := galacticObject("EdgeProvider", "", assignment.Provider)
	if err := cell.Get(ctx, client.ObjectKeyFromObject(provider), provider); err != nil {
		return nil, err
	}
	approved, _, _ := unstructured.NestedBool(provider.Object, "status", "approved")
	if string(provider.GetUID()) != assignment.ProviderUID || provider.GetDeletionTimestamp() != nil || !approved {
		return nil, fmt.Errorf("provider incarnation not approved")
	}
	capabilities, _, _ := unstructured.NestedSlice(provider.Object, "spec", "capabilities")
	for _, required := range []string{"SocketAccess", "PublicListener"} {
		matches := 0
		for _, entry := range capabilities {
			capability, ok := entry.(map[string]any)
			if ok && capability["name"] == required && capability["version"] == "v1" {
				matches++
			}
		}
		if matches != 1 {
			return nil, fmt.Errorf("provider lacks required listener capability")
		}
	}
	service := galacticObject("EdgeService", ref.ServiceRef.Namespace, ref.ServiceRef.Name)
	if err := cell.Get(ctx, client.ObjectKeyFromObject(service), service); err != nil {
		return nil, err
	}
	serviceProvider, _, _ := unstructured.NestedString(service.Object, "spec", "providerRef", "name")
	if string(service.GetUID()) != ref.ServiceRef.UID || service.GetDeletionTimestamp() != nil || serviceProvider != assignment.Provider {
		return nil, fmt.Errorf("listener service incarnation differs")
	}
	serviceObserved, _, _ := unstructured.NestedInt64(service.Object, "status", "observedGeneration")
	if serviceObserved != service.GetGeneration() || !currentConditions(service, "Admitted", "TrafficPolicyResolved") {
		return nil, fmt.Errorf("listener service not currently admitted")
	}
	serviceCapabilities, _, _ := unstructured.NestedStringSlice(service.Object, "spec", "capabilities")
	if !slices.Contains(serviceCapabilities, "SocketAccess") || !slices.Contains(serviceCapabilities, "PublicListener") {
		return nil, fmt.Errorf("service lacks required listener capabilities")
	}
	listener := galacticObject("EdgeListener", ref.Namespace, ref.Name)
	if err := cell.Get(ctx, client.ObjectKeyFromObject(listener), listener); err != nil {
		return nil, err
	}
	observed, _, _ := unstructured.NestedInt64(listener.Object, "status", "observedGeneration")
	if string(listener.GetUID()) != ref.UID || listener.GetDeletionTimestamp() != nil || observed != listener.GetGeneration() || !currentConditions(listener, "Accepted", "Programmed") {
		return nil, fmt.Errorf("listener incarnation not currently programmed")
	}
	for _, field := range []struct {
		path  []string
		value string
	}{
		{[]string{"spec", "providerRef", "name"}, assignment.Provider},
		{[]string{"spec", "serviceRef", "namespace"}, ref.ServiceRef.Namespace},
		{[]string{"spec", "serviceRef", "name"}, ref.ServiceRef.Name},
	} {
		value, _, _ := unstructured.NestedString(listener.Object, field.path...)
		if value != field.value {
			return nil, fmt.Errorf("listener scope differs")
		}
	}
	addresses, _, err := unstructured.NestedStringSlice(listener.Object, "spec", "addresses")
	expected, _ := PublicAddresses(assignment.Addresses)
	if err != nil || len(addresses) != len(expected) {
		return nil, fmt.Errorf("listener VIP set differs")
	}
	seen := map[string]bool{}
	for _, address := range addresses {
		if seen[address] || (address != assignment.Addresses.IPv4 && address != assignment.Addresses.IPv6) || address == "" {
			return nil, fmt.Errorf("listener VIP differs")
		}
		seen[address] = true
	}
	ports, _, _ := unstructured.NestedSlice(listener.Object, "spec", "ports")
	if len(ports) != 2 {
		return nil, fmt.Errorf("listener requires only TCP and UDP 443")
	}
	protocols := map[string]bool{}
	for _, entry := range ports {
		port, ok := entry.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid listener port")
		}
		protocol, _, _ := unstructured.NestedString(port, "protocol")
		public, _, _ := unstructured.NestedInt64(port, "port")
		backend, _, _ := unstructured.NestedInt64(port, "backendPort")
		wanted := map[string]int32{"tcp": ref.TCPBackendPort, "udp": ref.UDPBackendPort}[protocol]
		if protocols[protocol] || wanted == 0 || public != 443 || backend != int64(wanted) {
			return nil, fmt.Errorf("listener port differs")
		}
		protocols[protocol] = true
	}
	return listener, nil
}

func (d *KubernetesDriver) ObserveListener(ctx context.Context, endpoint *connect.ConnectEndpoint) (ListenerObservation, error) {
	listener, err := d.listener(ctx, endpoint)
	if err != nil {
		return ListenerObservation{}, err
	}
	return ListenerObservation{UID: string(listener.GetUID()), Generation: listener.GetGeneration(), ResourceVersion: listener.GetResourceVersion()}, nil
}

func (d *KubernetesDriver) listenerBackends(ctx context.Context, endpoint *connect.ConnectEndpoint, listener *unstructured.Unstructured, enabling bool, instances map[string]unstructured.Unstructured, heartbeats map[string]time.Time) error {
	backends, _, err := unstructured.NestedSlice(listener.Object, "status", "backends")
	if err != nil || len(backends) == 0 {
		return fmt.Errorf("listener has no backend evidence")
	}
	seen := map[string]bool{}
	serving := 0
	for _, entry := range backends {
		backend, ok := entry.(map[string]any)
		if !ok {
			return fmt.Errorf("invalid listener backend")
		}
		isServing, _, err := unstructured.NestedBool(backend, "serving")
		if err != nil {
			return fmt.Errorf("unknown backend serving state")
		}
		if enabling && !isServing {
			continue
		}
		name, _, _ := unstructured.NestedString(backend, "attachment")
		uid, _, _ := unstructured.NestedString(backend, "uid")
		parts := strings.Split(name, "/")
		if len(parts) != 2 || parts[0] != d.RuntimeNamespace || parts[1] == "" || uid == "" || seen[name] {
			return fmt.Errorf("invalid backend attachment identity")
		}
		seen[name] = true
		attachment := galacticObject("EdgeAttachment", parts[0], parts[1])
		if err := d.Cells[endpoint.Spec.Assignment.Cell].Get(ctx, client.ObjectKeyFromObject(attachment), attachment); err != nil {
			return err
		}
		if string(attachment.GetUID()) != uid || attachment.GetDeletionTimestamp() != nil {
			return fmt.Errorf("backend attachment incarnation differs")
		}
		instanceName, _, _ := unstructured.NestedString(attachment.Object, "spec", "instanceRef", "name")
		instance, exists := instances[instanceName]
		if !exists {
			return fmt.Errorf("backend lacks fenced provider instance")
		}
		podUID, _, _ := unstructured.NestedString(instance.Object, "spec", "podUID")
		node, _, _ := unstructured.NestedString(instance.Object, "spec", "nodeName")
		service := endpoint.Spec.Assignment.ListenerRef.ServiceRef
		for _, field := range []struct {
			path  []string
			value string
		}{
			{[]string{"spec", "providerRef", "name"}, endpoint.Spec.Assignment.Provider},
			{[]string{"spec", "serviceRef", "namespace"}, service.Namespace},
			{[]string{"spec", "serviceRef", "name"}, service.Name},
			{[]string{"spec", "serviceRef", "uid"}, service.UID},
			{[]string{"spec", "podUID"}, podUID},
			{[]string{"status", "nodeName"}, node},
		} {
			value, _, _ := unstructured.NestedString(attachment.Object, field.path...)
			if value == "" || value != field.value {
				return fmt.Errorf("backend attachment scope differs")
			}
		}
		for _, field := range []struct{ backend, attachment string }{{"node", "nodeName"}, {"address", "address"}, {"hostLink", "hostLink"}} {
			value, _, _ := unstructured.NestedString(backend, field.backend)
			actual, _, _ := unstructured.NestedString(attachment.Object, "status", field.attachment)
			if value == "" || value != actual {
				return fmt.Errorf("backend delivery identity differs")
			}
		}
		address, _, _ := unstructured.NestedString(backend, "address")
		parsed, err := netip.ParseAddr(address)
		if err != nil || !parsed.Is6() || parsed.Is4In6() || parsed.Zone() != "" {
			return fmt.Errorf("invalid private backend address")
		}
		created := attachment.GetCreationTimestamp()
		if !created.IsZero() && !heartbeats[instanceName].After(created.Time) && d.Awaiting != nil {
			d.Awaiting(instanceName, created.Time)
		}
		if created.IsZero() || !heartbeats[instanceName].After(created.Time) {
			return fmt.Errorf("backend has not acknowledged attachment incarnation")
		}
		if isServing {
			if !currentConditions(attachment, "Ready") || !programmedAttachment(attachment) {
				return fmt.Errorf("serving backend is not currently ready")
			}
			serving++
		}
	}
	if serving == 0 {
		return fmt.Errorf("listener has no serving backend")
	}
	return nil
}
