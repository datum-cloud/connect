package controller

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"
)

const (
	projectionFinalizer = "connect.datumapis.com/hub-placement"
	projectionUID       = "connect.datumapis.com/source-uid"
	projectionHostname  = "connect.datumapis.com/hostname"
	projectionNamespace = "masque-system"
)

type ConsumerPlacement struct {
	Enabled                                                     bool
	Project, SourceNamespace, Gateway, Location, Member, Domain string
	Hub                                                         client.Client
	StagingDNS                                                  string
	StagingWriter                                               client.Client
	verifyFrontend                                              func(context.Context, string) error
}

func (settings ConsumerPlacement) Validate() error {
	for field, value := range map[string]string{"project": settings.Project, "source namespace": settings.SourceNamespace, "gateway": settings.Gateway, "location": settings.Location, "member": settings.Member, "hostname": "cp-0000000000000000000000000000000000000000." + settings.Domain} {
		if issues := validation.IsDNS1123Subdomain(value); len(issues) > 0 {
			return fmt.Errorf("invalid %s: %v", field, issues)
		}
	}
	return nil
}

func (settings ConsumerPlacement) Setup(mgr mcmanager.Manager) error {
	return mcbuilder.ControllerManagedBy(mgr).Named("consumer-gateway-placement").For(&connect.ConnectGatewayPlacement{}, mcbuilder.WithEngageWithLocalCluster(false)).Complete(mcreconcile.Func(func(ctx context.Context, req mcreconcile.Request) (ctrl.Result, error) {
		cluster, err := mgr.GetCluster(ctx, req.ClusterName)
		if err != nil {
			return ctrl.Result{}, err
		}
		return settings.sync(ctx, cluster.GetClient(), string(req.ClusterName), req.NamespacedName)
	}))
}

func (settings ConsumerPlacement) selected(project string, key client.ObjectKey) bool {
	return project == settings.Project && key.Namespace == settings.SourceNamespace && key.Name == placementName(settings.Gateway, settings.Location)
}

func (settings ConsumerPlacement) children(projectName string, source *connect.ConnectGatewayPlacement) []*unstructured.Unstructured {
	digest := sha256.Sum256([]byte(projectName + "\x00" + source.Namespace + "\x00" + source.Name + "\x00" + string(source.UID)))
	name := fmt.Sprintf("cp-%x", digest[:20])
	placementKind := connect.GroupVersion.WithKind("ConnectGatewayPlacement")
	build := func(kind schema.GroupVersionKind, spec map[string]any) *unstructured.Unstructured {
		obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
		obj.SetGroupVersionKind(kind)
		obj.SetNamespace(projectionNamespace)
		obj.SetName(name)
		obj.SetLabels(map[string]string{projectionUID: string(source.UID)})
		return obj
	}
	placement := build(placementKind, map[string]any{"gatewayRef": source.Spec.GatewayRef, "locationRef": source.Spec.LocationRef})
	placement.SetAnnotations(map[string]string{projectionHostname: name + "." + settings.Domain})
	policy := build(schema.GroupVersionKind{Group: "policy.karmada.io", Version: "v1alpha1", Kind: "PropagationPolicy"}, map[string]any{
		"priority": int64(0), "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort",
		"resourceSelectors": []any{map[string]any{"apiVersion": placementKind.GroupVersion().String(), "kind": placementKind.Kind, "namespace": projectionNamespace, "name": name}},
		"placement":         map[string]any{"clusterAffinity": map[string]any{"clusterNames": []any{settings.Member}}},
	})
	return []*unstructured.Unstructured{placement, policy}
}

func (settings ConsumerPlacement) sync(ctx context.Context, project client.Client, projectName string, key client.ObjectKey) (ctrl.Result, error) {
	source := &connect.ConnectGatewayPlacement{}
	if err := project.Get(ctx, key, source); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	tracked := controllerutil.ContainsFinalizer(source, projectionFinalizer)
	active := settings.Enabled && settings.selected(projectName, key) && source.DeletionTimestamp.IsZero() && source.Spec.GatewayRef == settings.Gateway && source.Spec.LocationRef == settings.Location
	if active {
		gateway := &connect.ConnectGateway{}
		err := project.Get(ctx, client.ObjectKey{Namespace: key.Namespace, Name: source.Spec.GatewayRef}, gateway)
		if err != nil && !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		owner := metav1.GetControllerOf(source)
		active = err == nil && gateway.DeletionTimestamp.IsZero() && gateway.UID != "" && source.Namespace == gateway.Namespace && source.Spec.GatewayRef == gateway.Name && owner != nil && owner.UID == gateway.UID && owner.Name == gateway.Name && owner.Kind == "ConnectGateway" && owner.APIVersion == connect.GroupVersion.String() && source.Name == placementName(gateway.Name, settings.Location)
	}
	if !active {
		if result, handled, err := settings.stagingLifecycle(ctx, project, projectName, source, false); handled || err != nil {
			return result, err
		}
	}
	if !active && !tracked {
		return ctrl.Result{}, nil
	}
	if source.UID == "" {
		return ctrl.Result{}, fmt.Errorf("source placement lacks UID")
	}
	if active && !tracked {
		controllerutil.AddFinalizer(source, projectionFinalizer)
		return ctrl.Result{RequeueAfter: time.Second}, project.Update(ctx, source)
	}
	if settings.Hub == nil {
		return ctrl.Result{}, fmt.Errorf("restore --karmada-kubeconfig to reconcile finalized placement %s", key)
	}
	children := settings.children(projectName, source)
	missing := make([]bool, len(children))
	repairs := make([]*unstructured.Unstructured, 0, len(children))
	for index, desired := range children {
		current := &unstructured.Unstructured{}
		current.SetGroupVersionKind(desired.GroupVersionKind())
		err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(desired), current)
		if apierrors.IsNotFound(err) {
			missing[index] = true
			continue
		}
		if err != nil {
			return ctrl.Result{}, err
		}
		if current.GetLabels()[projectionUID] != string(source.UID) {
			return ctrl.Result{}, fmt.Errorf("hub %s %s owned elsewhere", desired.GetKind(), desired.GetName())
		}
		if !active {
			uid, rv := current.GetUID(), current.GetResourceVersion()
			if uid == "" || rv == "" {
				return ctrl.Result{}, fmt.Errorf("hub child lacks deletion preconditions")
			}
			if current.GetDeletionTimestamp() == nil {
				if err := settings.Hub.Delete(ctx, current, client.Preconditions{UID: &uid, ResourceVersion: &rv}); client.IgnoreNotFound(err) != nil {
					return ctrl.Result{}, err
				}
			}
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		if current.GetDeletionTimestamp() != nil {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		if repairChild(current, desired) {
			if current.GetUID() == "" || current.GetResourceVersion() == "" {
				return ctrl.Result{}, fmt.Errorf("hub child lacks update preconditions")
			}
			repairs = append(repairs, current)
		}
	}
	if !active {
		controllerutil.RemoveFinalizer(source, projectionFinalizer)
		return ctrl.Result{}, project.Update(ctx, source)
	}
	for _, current := range repairs {
		if err := settings.Hub.Update(ctx, current); err != nil {
			return ctrl.Result{}, err
		}
	}
	for index, desired := range children {
		if missing[index] {
			if err := settings.Hub.Create(ctx, desired); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	if result, handled, err := settings.stagingLifecycle(ctx, project, projectName, source, true); handled || err != nil {
		return result, err
	}
	return ctrl.Result{RequeueAfter: time.Minute}, nil
}

func repairChild(current, desired *unstructured.Unstructured) bool {
	before := current.DeepCopy()
	spec, _ := current.Object["spec"].(map[string]any)
	if spec == nil {
		spec = map[string]any{}
		current.Object["spec"] = spec
	}
	for field, value := range desired.Object["spec"].(map[string]any) {
		if field == "placement" {
			placement, _ := spec[field].(map[string]any)
			if placement == nil {
				placement = map[string]any{}
				spec[field] = placement
			}
			delete(placement, "clusterAffinities")
			placement["clusterAffinity"] = value.(map[string]any)["clusterAffinity"]
		} else {
			spec[field] = value
		}
	}
	if hostname, owned := desired.GetAnnotations()[projectionHostname]; owned {
		annotations := current.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[projectionHostname] = hostname
		current.SetAnnotations(annotations)
	}
	return !reflect.DeepEqual(current.Object, before.Object)
}
