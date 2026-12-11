package main

import (
	"context"
	"flag"
	"strings"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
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
		"credential broker":        {func(o *endpointFlags) { o.CredentialAddress = ":8443" }, "credential broker"},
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
			if _, err := options.setup(nil, nil, nil); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("setup error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestGatewayDemandReachabilityCheck(t *testing.T) {
	ctx := context.Background()
	if err := demandReachabilityCheck(false)(ctx, "gw.connect.example.test", "digest", connect.EndpointAddresses{}); err != nil {
		t.Fatalf("disabled check failed: %v", err)
	}
	// The enabled check refuses a listener with no public address before it
	// dials anything.
	if err := demandReachabilityCheck(true)(ctx, "gw.connect.example.test", "digest", connect.EndpointAddresses{}); err == nil {
		t.Fatal("enabled check passed a listener with no address")
	}
}

// The reachability check needs outbound UDP and TCP 443 from the controller,
// so it stays off until an environment enables it.
func TestGatewayDemandReachabilityCheckDefaultsOff(t *testing.T) {
	var options endpointFlags
	options.register()
	registered := flag.Lookup("gateway-demand-reachability-check")
	if registered == nil || registered.DefValue != "false" || options.DemandReachability {
		t.Fatalf("gateway-demand-reachability-check default = %+v, want false", registered)
	}
}
