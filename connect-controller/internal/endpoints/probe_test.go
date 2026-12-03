package endpoints

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeRequiresCurrentCompleteExternalEvidence(t *testing.T) {
	now := time.Now()
	endpoint := endpointFixture()
	endpoint.Status.Revision = 4
	endpoint.Status.CertificateRevision = "leaf-revision"
	valid := ProbeReport{EndpointRef: ProbeEndpointReference{Namespace: "masque", Name: endpoint.Name}, Hostname: endpoint.Spec.Hostname, Revision: 4, CertificateRevision: "leaf-revision", Cell: "cell-a", CheckedAt: now, HTTP3: true, HTTP2: true, DNS: true}
	report := valid
	listener := ListenerObservation{UID: endpoint.Spec.Assignment.ListenerRef.UID, Generation: 2, ResourceVersion: "9"}
	valid.Listener, valid.Assignment, valid.EndpointUID, valid.Kind = listener, endpoint.Spec.Assignment, string(endpoint.UID), "ListenerReachability"
	valid.AddressChecks = VerifiedAddressChecks(endpoint.Spec.Assignment.Addresses)
	report = valid
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/endpoints/masque/"+endpoint.Name {
			t.Error("probe targeted wrong endpoint")
		}
		_ = json.NewEncoder(writer).Encode(report)
	}))
	defer server.Close()
	probe, err := HTTPProbe(server.URL+"/endpoints", "masque", server.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := probe(context.Background(), endpoint, listener, false); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ProbeReport){
		"continuity only":     func(value *ProbeReport) { value.PreviousRevision, value.PreviousCertificateRevision = 3, "prior" },
		"stale":               func(value *ProbeReport) { value.CheckedAt = now.Add(-11 * time.Second) },
		"future":              func(value *ProbeReport) { value.CheckedAt = now.Add(time.Second) },
		"revision":            func(value *ProbeReport) { value.Revision-- },
		"certificate":         func(value *ProbeReport) { value.CertificateRevision = "old" },
		"cell":                func(value *ProbeReport) { value.Cell = "other" },
		"identity":            func(value *ProbeReport) { value.EndpointRef.Name = "other" },
		"namespace":           func(value *ProbeReport) { value.EndpointRef.Namespace = "other" },
		"hostname":            func(value *ProbeReport) { value.Hostname = "other.example.test" },
		"h3":                  func(value *ProbeReport) { value.HTTP3 = false },
		"h2":                  func(value *ProbeReport) { value.HTTP2 = false },
		"dns":                 func(value *ProbeReport) { value.DNS = false },
		"listener-generation": func(value *ProbeReport) { value.Listener.Generation++ },
		"listener-version":    func(value *ProbeReport) { value.Listener.ResourceVersion = "old" },
		"listener-uid":        func(value *ProbeReport) { value.Listener.UID = "replaced" },
		"provider-uid":        func(value *ProbeReport) { value.Assignment.ProviderUID = "replaced" },
		"vip":                 func(value *ProbeReport) { value.Assignment.Addresses.IPv4 = "192.0.2.11" },
		"missing-family":      func(value *ProbeReport) { value.AddressChecks = value.AddressChecks[:1] },
		"duplicate-family": func(value *ProbeReport) {
			value.AddressChecks = []AddressCheck{value.AddressChecks[0], value.AddressChecks[0]}
		},
		"wrong-family": func(value *ProbeReport) {
			value.AddressChecks = []AddressCheck{{Address: endpoint.Spec.Assignment.Addresses.IPv4, Family: "IPv6", HTTP2: true, HTTP3: true}, value.AddressChecks[1]}
		},
		"wrong-probe-kind": func(value *ProbeReport) { value.Kind = "CONNECT-IP" },
		"extra-address": func(value *ProbeReport) {
			value.AddressChecks = append(append([]AddressCheck{}, value.AddressChecks...), AddressCheck{Address: "192.0.2.11", Family: "IPv4", HTTP2: true, HTTP3: true})
		},
		"false-per-family-h3": func(value *ProbeReport) {
			value.AddressChecks = append([]AddressCheck{}, value.AddressChecks...)
			value.AddressChecks[0].HTTP3 = false
		},
		"false-per-family-h2": func(value *ProbeReport) {
			value.AddressChecks = append([]AddressCheck{}, value.AddressChecks...)
			value.AddressChecks[1].HTTP2 = false
		},
		"missing-resource-version": func(value *ProbeReport) { value.Listener.ResourceVersion = "" },
	} {
		t.Run(name, func(t *testing.T) {
			report = valid
			mutate(&report)
			if err := probe(context.Background(), endpoint, listener, false); err == nil {
				t.Fatal("incomplete evidence accepted")
			}
		})
	}
	if _, err := HTTPProbe("http://untrusted.example.test", "masque", server.Client(), time.Now); err == nil {
		t.Fatal("plaintext probe accepted")
	}
}
