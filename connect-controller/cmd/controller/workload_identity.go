package main

import (
	"errors"
	"flag"
	"strings"
	"time"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"go.datum.net/connect-controller/internal/controller"
	"go.datum.net/connect-controller/internal/endpoints"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

// workloadIdentityFlags turn on the workload identity renderer, which
// delivers each network's settings to Galactic's cells through the Karmada
// hub, beside gateway demand.
type workloadIdentityFlags struct {
	Enabled   bool
	Locations string
	Provider  string
	MaxKeyAge time.Duration
}

func (options *workloadIdentityFlags) register(set *flag.FlagSet) {
	set.BoolVar(&options.Enabled, "workload-identity-renderer", false, "admit workloads to networks by identity token: deliver each network's settings to Galactic's cells through the Karmada hub; needs gateway-demand")
	set.StringVar(&options.Locations, "workload-identity-locations", "", "required with workload-identity-renderer: comma-separated Locations whose cells accept workload identity settings, or * for every Location")
	set.StringVar(&options.Provider, "workload-identity-provider", "masque", "Galactic EdgeProvider that admits the workloads")
	set.DurationVar(&options.MaxKeyAge, "workload-identity-max-key-age", workloadidentity.DefaultMaxKeyAge, "how long after an issuer's keys were last fetched its rules still count; must be longer than the issuer controller keeps keys it can't fetch, 24h by default")
}

// locations are the Locations settings may be delivered to, or nil for every
// one, which only * asks for: a value that names none is an error, so an unset
// variable never turns on every Location.
func (options workloadIdentityFlags) locations() (map[string]bool, error) {
	allowed := map[string]bool{}
	for _, name := range strings.Split(options.Locations, ",") {
		if name = strings.TrimSpace(name); name != "" {
			allowed[name] = true
		}
	}
	switch {
	case allowed["*"] && len(allowed) == 1:
		return nil, nil
	case len(allowed) == 0 || allowed["*"]:
		return nil, errors.New("workload-identity-locations must name Locations, or be * alone for every one")
	}
	return allowed, nil
}

// The requests a second the renderer may make of one kind, to the hub and to
// Milo's root, and how many at once before that. Every 30 seconds a check makes
// two listings on the hub for each Location of its network, so 1,500 pairs of a
// network and a Location need this much, and client-go's default of 5, which a
// client built from a file has otherwise, is enough for 75. One worker that
// waits for each answer stays below it. It is a limit all the same, since the
// hub is shared.
const (
	rendererQPS   = 100
	rendererBurst = 200
)

// rendererConfig is config with the renderer's own limits, for clients that no
// one else uses.
func rendererConfig(config *rest.Config) *rest.Config {
	own := rest.CopyConfig(config)
	own.QPS, own.Burst = rendererQPS, rendererBurst
	return own
}

// renderer builds the renderer the flags ask for, or nil. It is built before
// the manager, which runs its teardown when a project stops using Connect. root
// reaches Milo's root.
func (options workloadIdentityFlags) renderer(endpointOptions endpointFlags, writer *projectWriter, root *rest.Config) (*controller.WorkloadIdentityRenderer, error) {
	if !options.Enabled {
		return nil, nil
	}
	if !endpointOptions.Demand || writer == nil {
		return nil, errors.New("workload-identity-renderer requires gateway-demand")
	}
	if options.MaxKeyAge <= 0 {
		return nil, errors.New("workload-identity-max-key-age must be positive")
	}
	allowed, err := options.locations()
	if err != nil {
		return nil, err
	}
	hubConfig, err := restConfig(endpointOptions.KarmadaConfig)
	if err != nil {
		return nil, err
	}
	hub, err := client.New(rendererConfig(hubConfig), client.Options{})
	if err != nil {
		return nil, err
	}
	rootClient, err := client.New(rendererConfig(root), client.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}
	names, err := controller.NewHubNames(hubConfig, endpointOptions.RuntimeNamespace)
	if err != nil {
		return nil, err
	}
	return &controller.WorkloadIdentityRenderer{
		Root:      rootClient,
		Service:   &endpoints.Service{Reconciler: &endpoints.Reconciler{Project: writer.client}, Namespace: endpointOptions.Namespace},
		Hub:       hub,
		HubNames:  names,
		Writer:    &workloadidentity.Writer{Hub: hub, Namespace: endpointOptions.RuntimeNamespace, Provider: options.Provider, Now: time.Now},
		Locations: allowed,
		MaxKeyAge: options.MaxKeyAge,
		Now:       time.Now,
	}, nil
}
