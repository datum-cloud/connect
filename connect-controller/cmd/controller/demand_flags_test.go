package main

import (
	"flag"
	"strings"
	"testing"
)

func TestGatewayDemandFlags(t *testing.T) {
	complete := func() endpointFlags {
		return endpointFlags{Demand: true, OrdinaryDNS01: true, RuntimeNamespace: "masque-system", ProjectConfig: "project", Namespace: "service", Domain: "connect.example.test", Zone: "shared", KarmadaConfig: "hub", CertificateConfig: "certificates", CertificateNamespace: "certificate-store"}
	}
	for name, test := range map[string]struct {
		change func(*endpointFlags)
		want   string
	}{
		"managed endpoints":        {func(o *endpointFlags) { o.Enabled = true }, "cannot use legacy managed endpoints"},
		"endpoint config":          {func(o *endpointFlags) { o.ConfigFile = "config.json" }, "cannot use legacy managed endpoints"},
		"probe":                    {func(o *endpointFlags) { o.ProbeCA = "ca.pem" }, "cannot use probe"},
		"writer-bound":             {func(o *endpointFlags) { o.CertificateWriterUID = "writer" }, "writer-bound"},
		"no ordinary DNS01":        {func(o *endpointFlags) { o.OrdinaryDNS01 = false }, "requires endpoint-ordinary-dns01"},
		"other runtime":            {func(o *endpointFlags) { o.RuntimeNamespace = "runtime" }, "requires runtime namespace masque-system"},
		"no zone":                  {func(o *endpointFlags) { o.Zone = "" }, "certificate store flags"},
		"no certificate store":     {func(o *endpointFlags) { o.CertificateConfig = "" }, "certificate store flags"},
		"no certificate namespace": {func(o *endpointFlags) { o.CertificateNamespace = "" }, "certificate store flags"},
		"no hub":                   {func(o *endpointFlags) { o.KarmadaConfig = "" }, "certificate store flags"},
	} {
		t.Run(name, func(t *testing.T) {
			options := complete()
			test.change(&options)
			if _, err := options.setup(nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("setup error = %v, want %q", err, test.want)
			}
		})
	}
}

// The reachability check flag is accepted so existing deployments start, but
// it does nothing: reachability is left to external monitoring.
func TestGatewayDemandReachabilityFlagIsAcceptedAndIgnored(t *testing.T) {
	var options endpointFlags
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	options.register(set)
	for _, name := range []string{"gateway-demand-reachability-check", "endpoint-resync"} {
		registered := set.Lookup(name)
		if registered == nil || !strings.Contains(registered.Usage, "deprecated and ignored") {
			t.Fatalf("flag %s = %+v, want it registered and documented as deprecated and ignored", name, registered)
		}
	}
}
