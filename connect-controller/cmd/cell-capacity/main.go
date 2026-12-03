package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"reflect"
	"regexp"
	"syscall"
	"time"

	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const namespace = "masque-system"

var requestName = regexp.MustCompile(`^ce-[a-f0-9]{40}$`)
var requestKind = schema.GroupVersionKind{Group: "connect.datumapis.com", Version: "v1alpha1", Kind: "GatewayProvisioningRequest"}

func local(request *unstructured.Unstructured, metro string, at time.Time) bool {
	location, _, _ := unstructured.NestedString(request.Object, "spec", "location")
	hostname, _, _ := unstructured.NestedString(request.Object, "spec", "hostname")
	created := request.GetCreationTimestamp()
	return !created.IsZero() && !created.After(at) && request.GetNamespace() == namespace && request.GetUID() != "" && request.GetResourceVersion() != "" && request.GetGeneration() > 0 && request.GetDeletionTimestamp() == nil && requestName.MatchString(request.GetName()) && location == metro && len(validation.IsDNS1123Subdomain(hostname)) == 0
}

func reconcile(ctx context.Context, cell client.Client, config endpoints.Capacity) error {
	requests := &unstructured.UnstructuredList{}
	requests.SetGroupVersionKind(requestKind.GroupVersion().WithKind(requestKind.Kind + "List"))
	if err := cell.List(ctx, requests, client.InNamespace(namespace)); err != nil {
		return err
	}
	at := time.Now().UTC()
	var valid []*unstructured.Unstructured
	for index := range requests.Items {
		if local(&requests.Items[index], config.Metro, at) {
			valid = append(valid, &requests.Items[index])
		}
	}
	if len(valid) == 0 {
		return nil
	}
	observation, observeErr := endpoints.ObserveCellCapacity(ctx, cell, namespace, config.Assignment, time.Now)
	assignment, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&config.Assignment)
	if err != nil {
		return err
	}
	var writeErr error
	for _, request := range valid {
		if time.Since(at) >= time.Minute {
			return errors.Join(writeErr, fmt.Errorf("capacity snapshot expired"))
		}
		status := map[string]any{"observedRequestUID": string(request.GetUID()), "observedGeneration": request.GetGeneration(), "observedAt": at.Format(time.RFC3339Nano), "phase": "Pending"}
		if observeErr == nil {
			status["phase"] = "CapacityVerified"
			status["capacity"] = map[string]any{"assignment": assignment, "listenerGeneration": observation.Generation, "listenerResourceVersion": observation.ResourceVersion}
		}
		if freshUnchanged(request, status, at, time.Now()) {
			continue
		}
		request.Object["status"] = status
		if err := cell.Status().Update(ctx, request); err != nil {
			writeErr = errors.Join(writeErr, err)
		}
	}
	return errors.Join(observeErr, writeErr)
}

func freshUnchanged(request *unstructured.Unstructured, desired map[string]any, snapshot, now time.Time) bool {
	prior, ok := request.Object["status"].(map[string]any)
	stamp, _ := prior["observedAt"].(string)
	observed, err := time.Parse(time.RFC3339Nano, stamp)
	if !ok || err != nil || observed.Before(request.GetCreationTimestamp().Time) || observed.After(snapshot) || now.Sub(observed) >= 30*time.Second || len(prior) != len(desired) {
		return false
	}
	for key, value := range desired {
		if key != "observedAt" && !reflect.DeepEqual(value, prior[key]) {
			return false
		}
	}
	return true
}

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
		err := reconcile(round, cell, config)
		cancel()
		if err != nil {
			log.Printf("capacity observation: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}
