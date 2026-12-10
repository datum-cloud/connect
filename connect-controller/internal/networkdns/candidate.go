// Package networkdns reads the resolver settings of a single NetworkContext.
package networkdns

import (
	"net/netip"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Candidate struct {
	Resolver netip.Prefix
	Suffix   string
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

func Derive(obj *unstructured.Unstructured, networkUID, locationName string) *Candidate {
	if obj == nil || obj.GetDeletionTimestamp() != nil || obj.GetGeneration() < 1 || networkUID == "" || locationName == "" || obj.GetLabels()["networking.datumapis.com/network-uid"] != networkUID {
		return nil
	}
	location, _, _ := unstructured.NestedString(obj.Object, "spec", "location", "name")
	deleting, _, err := unstructured.NestedBool(obj.Object, "spec", "networkDeleting")
	if err != nil || deleting || location != locationName {
		return nil
	}
	var dns settings
	dnsMap, ok, err := unstructured.NestedMap(obj.Object, "spec", "dns")
	if !ok || err != nil || runtime.DefaultUnstructuredConverter.FromUnstructured(dnsMap, &dns) != nil {
		return nil
	}
	if dns.ContextRef.Name == "" || dns.AccessBindingRef.Name == "" || len(dns.Nameservers) != 1 {
		return nil
	}
	addr, err := netip.ParseAddr(dns.Nameservers[0])
	if err != nil || !addr.Is6() || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.Zone() != "" {
		return nil
	}
	if len(dns.Searches) != 1 {
		return nil
	}
	suffix := strings.TrimSuffix(strings.ToLower(dns.Searches[0]), ".")
	if len(validation.IsDNS1123Subdomain(suffix)) != 0 {
		return nil
	}
	return &Candidate{netip.PrefixFrom(addr, 128), suffix}
}
