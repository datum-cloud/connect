package main

import (
	"context"
	"encoding/json"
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

func main() {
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
