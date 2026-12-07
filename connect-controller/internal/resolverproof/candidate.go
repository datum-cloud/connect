// Package resolverproof reads NSO observations. A candidate is not a forwarding grant.
package resolverproof

import (
	"net/netip"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Identity struct{ NetworkUID, LocationName, ConsumerVPCUID string }
type Candidate struct {
	Identity       Identity
	SourceRevision string
	Resolver       netip.Prefix
	Suffixes       []string
	ValidUntil     time.Time
}

type reference struct {
	Name string `json:"name"`
}
type settings struct {
	ContextRef       reference `json:"contextRef"`
	AccessBindingRef reference `json:"accessBindingRef"`
	Nameservers      []string  `json:"nameservers"`
	Searches         []string  `json:"searches"`
}
type proof struct {
	NetworkUID     string      `json:"networkUID"`
	LocationName   string      `json:"locationName"`
	ConsumerVPCUID string      `json:"consumerVPCUID"`
	SourceRevision string      `json:"sourceRevision"`
	ValidUntil     metav1.Time `json:"validUntil"`
}
type observation struct {
	Conditions []metav1.Condition `json:"conditions"`
	DNSAccess  struct {
		ContextRef       reference `json:"contextRef"`
		AccessBindingRef reference `json:"accessBindingRef"`
		Nameservers      []string  `json:"nameservers"`
		Proof            proof     `json:"proof"`
	} `json:"dnsAccess"`
}

func Derive(enabled bool, obj *unstructured.Unstructured, expected Identity, now time.Time) *Candidate {
	if !enabled || obj == nil || obj.GetDeletionTimestamp() != nil || obj.GetGeneration() < 1 || now.IsZero() || expected.NetworkUID == "" || expected.LocationName == "" || expected.ConsumerVPCUID == "" || obj.GetLabels()["networking.datumapis.com/network-uid"] != expected.NetworkUID {
		return nil
	}
	location, _, _ := unstructured.NestedString(obj.Object, "spec", "location", "name")
	deleting, _, err := unstructured.NestedBool(obj.Object, "spec", "networkDeleting")
	if err != nil || deleting || location != expected.LocationName {
		return nil
	}
	var status observation
	var dns settings
	statusMap, ok, err := unstructured.NestedMap(obj.Object, "status")
	if !ok || err != nil || runtime.DefaultUnstructuredConverter.FromUnstructured(statusMap, &status) != nil {
		return nil
	}
	ready := false
	for _, condition := range status.Conditions {
		if condition.Type == "DNSReady" {
			if ready || condition.Status != metav1.ConditionTrue || condition.ObservedGeneration != obj.GetGeneration() {
				return nil
			}
			ready = true
		}
	}
	access := status.DNSAccess
	path := access.Proof
	if !ready || (Identity{path.NetworkUID, path.LocationName, path.ConsumerVPCUID}) != expected || path.SourceRevision == "" || path.SourceRevision != obj.GetAnnotations()["networking.datumapis.com/internal-dns-source-revision"] || !path.ValidUntil.After(now) {
		return nil
	}
	dnsMap, ok, err := unstructured.NestedMap(obj.Object, "spec", "dns")
	if !ok || err != nil || runtime.DefaultUnstructuredConverter.FromUnstructured(dnsMap, &dns) != nil {
		return nil
	}
	if dns.ContextRef.Name == "" || dns.ContextRef != access.ContextRef || dns.AccessBindingRef.Name == "" || dns.AccessBindingRef != access.AccessBindingRef || len(access.Nameservers) != 1 || len(dns.Nameservers) != 1 || dns.Nameservers[0] != access.Nameservers[0] || len(dns.Searches) == 0 || len(dns.Searches) > 6 {
		return nil
	}
	addr, err := netip.ParseAddr(access.Nameservers[0])
	if err != nil || !addr.Is6() || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.Zone() != "" {
		return nil
	}
	if len(dns.Searches) != 1 || dns.Searches[0] != obj.GetAnnotations()["networking.datumapis.com/internal-dns-suffix"] {
		return nil
	}
	suffix := strings.TrimSuffix(strings.ToLower(dns.Searches[0]), ".")
	if len(validation.IsDNS1123Subdomain(suffix)) != 0 {
		return nil
	}
	return &Candidate{expected, path.SourceRevision, netip.PrefixFrom(addr, 128), []string{suffix}, path.ValidUntil.Time}
}
