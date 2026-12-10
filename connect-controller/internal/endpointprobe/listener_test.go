package endpointprobe

import (
	"context"
	"fmt"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func addListenerFixture(t *testing.T, cell client.Client, now time.Time) {
	t.Helper()
	conditions := func(names ...string) []any {
		result := []any{}
		for _, name := range names {
			result = append(result, map[string]any{"type": name, "status": "True", "observedGeneration": int64(1)})
		}
		return result
	}
	for _, object := range []map[string]any{
		{"kind": "EdgeProvider", "metadata": map[string]any{"name": "masque", "uid": "provider-uid"}, "spec": map[string]any{"capabilities": []any{map[string]any{"name": "SocketAccess", "version": "v1"}, map[string]any{"name": "PublicListener", "version": "v1"}}}, "status": map[string]any{"approved": true}},
		{"kind": "EdgeService", "metadata": map[string]any{"namespace": "ingress", "name": "public", "uid": "service-uid", "generation": int64(1)}, "spec": map[string]any{"providerRef": map[string]any{"name": "masque"}, "capabilities": []any{"SocketAccess", "PublicListener"}}, "status": map[string]any{"observedGeneration": int64(1), "conditions": conditions("Admitted", "TrafficPolicyResolved")}},
		{"kind": "EdgeAttachment", "metadata": map[string]any{"namespace": "masque-system", "name": "ingress", "uid": "attachment-uid", "generation": int64(1), "creationTimestamp": now.Add(-20 * time.Second).Format(time.RFC3339)}, "spec": map[string]any{"providerRef": map[string]any{"name": "masque"}, "serviceRef": map[string]any{"namespace": "ingress", "name": "public", "uid": "service-uid"}, "instanceRef": map[string]any{"name": "ei-pod"}, "podUID": "pod"}, "status": map[string]any{"nodeName": "node", "address": "fd00::10", "hostLink": "veth", "conditions": conditions("Ready", "Programmed")}},
		{"kind": "EdgeListener", "metadata": map[string]any{"namespace": "masque-system", "name": "public", "uid": "listener-uid", "generation": int64(1)}, "spec": map[string]any{"providerRef": map[string]any{"name": "masque"}, "serviceRef": map[string]any{"namespace": "ingress", "name": "public"}, "addresses": []any{"192.0.2.10", "2001:db8::10"}, "ports": []any{map[string]any{"protocol": "tcp", "port": int64(443), "backendPort": int64(8443)}, map[string]any{"protocol": "udp", "port": int64(443), "backendPort": int64(8443)}}}, "status": map[string]any{"observedGeneration": int64(1), "conditions": conditions("Accepted", "Programmed"), "backends": []any{map[string]any{"attachment": "masque-system/ingress", "uid": "attachment-uid", "node": "node", "address": "fd00::10", "hostLink": "veth", "serving": true}}}},
	} {
		object["apiVersion"] = "galactic.datumapis.com/v1alpha1"
		if err := cell.Create(context.Background(), &unstructured.Unstructured{Object: object}); err != nil {
			t.Fatal(err)
		}
	}
}

type dnsFixture struct {
	canonical map[string]string
	addresses map[string][]string
}

func (fixture dnsFixture) LookupCNAME(_ context.Context, hostname string) (string, error) {
	name, ok := fixture.canonical[hostname]
	if !ok {
		return "", fmt.Errorf("not found")
	}
	return name, nil
}

func (fixture dnsFixture) LookupHost(_ context.Context, hostname string) ([]string, error) {
	addresses, ok := fixture.addresses[hostname]
	if !ok {
		return nil, fmt.Errorf("not found")
	}
	return addresses, nil
}

func TestDirectDNSWithoutRegionalRecord(t *testing.T) {
	expected := connect.EndpointAddresses{IPv4: "192.0.2.10", IPv6: "2001:db8::10"}
	fixture := dnsFixture{canonical: map[string]string{"host": "HOST."}, addresses: map[string][]string{"host": {expected.IPv4, expected.IPv6}}}
	if err := verifyDNS(context.Background(), fixture, "host", "frontend", expected); err != nil {
		t.Fatal(err)
	}
	fixture.addresses["host"] = []string{expected.IPv4}
	if err := verifyDNS(context.Background(), fixture, "host", "frontend", expected); err == nil {
		t.Fatal("accepted direct hostname missing its assigned IPv6 address")
	}
}

func TestDNSRequiresExactSelectedListenerVIPFamilies(t *testing.T) {
	for _, scenario := range []string{"valid", "ipv4-only", "ipv6-only", "wrong-cname", "empty", "wrong-endpoint", "wrong-frontend", "extra-vip", "missing-v4", "missing-v6", "mapped-v4", "wrong-family"} {
		t.Run(scenario, func(t *testing.T) {
			expected := connect.EndpointAddresses{IPv4: "192.0.2.10", IPv6: "2001:db8::10"}
			fixture := dnsFixture{canonical: map[string]string{"host": "frontend.", "frontend": "frontend."}, addresses: map[string][]string{"host": {"192.0.2.10", "2001:db8::10"}, "frontend": {"2001:db8::10", "192.0.2.10"}}}
			switch scenario {
			case "ipv4-only":
				expected.IPv6 = ""
				fixture.addresses["host"], fixture.addresses["frontend"] = []string{expected.IPv4}, []string{expected.IPv4}
			case "ipv6-only":
				expected.IPv4 = ""
				fixture.addresses["host"], fixture.addresses["frontend"] = []string{expected.IPv6}, []string{expected.IPv6}
			case "wrong-cname":
				fixture.canonical["host"] = "other."
			case "empty":
				fixture.addresses["host"] = nil
			case "wrong-endpoint":
				fixture.addresses["host"][0] = "192.0.2.11"
			case "wrong-frontend":
				fixture.addresses["frontend"][1] = "192.0.2.11"
			case "extra-vip":
				fixture.addresses["host"] = append(fixture.addresses["host"], "192.0.2.11")
			case "missing-v4":
				fixture.addresses["host"] = fixture.addresses["host"][1:]
			case "missing-v6":
				fixture.addresses["host"] = fixture.addresses["host"][:1]
			case "mapped-v4":
				fixture.addresses["host"][0] = "::ffff:192.0.2.10"
			case "wrong-family":
				expected.IPv4 = expected.IPv6
			}
			err := verifyDNS(context.Background(), fixture, "host", "frontend", expected)
			valid := scenario == "valid" || scenario == "ipv4-only" || scenario == "ipv6-only"
			if valid && err != nil {
				t.Fatal(err)
			}
			if !valid && err == nil {
				t.Fatal("untrusted DNS accepted")
			}
		})
	}
}
