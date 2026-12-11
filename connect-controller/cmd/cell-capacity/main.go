package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The agent supports up to 50 serving requests per cell. A round then makes
// about 4 calls per request (status, certificate, endpoint and registration)
// plus the shared reads, about 220 calls in all: 11 seconds at 20 QPS, inside
// the 45-second round and the 30-second status refresh.
const (
	defaultQPS   = 20
	defaultBurst = 40
)

type options struct {
	qps   float64
	burst int
}

func parseOptions(args []string) (options, error) {
	var parsed options
	flags := flag.NewFlagSet("cell-capacity", flag.ContinueOnError)
	flags.Float64Var(&parsed.qps, "kube-api-qps", defaultQPS, "sustained requests per second to the cell API server")
	flags.IntVar(&parsed.burst, "kube-api-burst", defaultBurst, "request burst allowed above --kube-api-qps")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if parsed.qps <= 0 || parsed.burst <= 0 {
		return options{}, fmt.Errorf("--kube-api-qps and --kube-api-burst must be positive")
	}
	return parsed, nil
}

func main() {
	opts, err := parseOptions(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	var config endpoints.Capacity
	raw, err := os.ReadFile("/etc/connect/capacity.json")
	if err != nil {
		log.Fatal(err)
	}
	if err = json.Unmarshal(raw, &config); err != nil {
		log.Fatal(err)
	}
	if len(validation.IsDNS1123Label(config.Metro)) != 0 {
		log.Fatal("invalid local location")
	}
	if err = endpoints.ValidateAssignment(config.Assignment); err != nil {
		log.Fatal(err)
	}
	kube, err := rest.InClusterConfig()
	if err != nil {
		log.Fatal(err)
	}
	kube.QPS, kube.Burst = float32(opts.qps), opts.burst
	cell, err := client.New(kube, client.Options{})
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for ctx.Err() == nil {
		round, cancel := context.WithTimeout(ctx, 45*time.Second)
		err := endpoints.ReconcileCell(round, cell, config)
		cancel()
		if err != nil {
			log.Printf("cell agent round: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}
