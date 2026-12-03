package endpoints

import (
	"context"
	"errors"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestDemandReceiptRecovery(t *testing.T) {
	for _, kind := range []schema.GroupVersionKind{demandGVK, policyGVK, placementGVK} {
		for _, fault := range []string{"deny-create", "lost-active", "lost-deleting", "replaced", "changed", "forbidden-read", "timeout-active", "timeout-deleting", "rollback-failed", "wrong-nonce", "missing-nonce", "ambiguous-legacy", "timeout-recreate"} {
			t.Run(kind.Kind+"/"+fault, func(t *testing.T) {
				ctx := context.Background()
				statusFailure := errors.New("receipt write lost")
				deny := apierrors.NewForbidden(kind.GroupVersion().WithResource("children").GroupResource(), "child", errors.New("denied"))
				failReceipt, denyRead := true, false
				lostReply := fault == "timeout-active" || fault == "timeout-deleting" || fault == "wrong-nonce" || fault == "missing-nonce" || fault == "ambiguous-legacy"
				uidWriteFailure := errors.New("UID write failed")
				rollbackFailure := errors.New("rollback failed")
				store := interceptor.NewClient(resourceClient(t).(client.WithWatch), interceptor.Funcs{
					Update: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
						if fault == "rollback-failed" && failReceipt && obj.GetAnnotations()[demandUIDAnnotation(object(kind, "", ""))] != "" {
							return uidWriteFailure
						}
						return target.Update(ctx, obj, opts...)
					},
					SubResourceUpdate: func(ctx context.Context, target client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
						for _, receipt := range obj.(*connect.ConnectEndpoint).Status.DeliveryReceipts {
							if failReceipt && receipt.Kind == kind.Kind && receipt.State == "Created" {
								return statusFailure
							}
						}
						return target.SubResource(sub).Update(ctx, obj, opts...)
					},
				})
				endpoint, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "tenant", CustomerProjectUID: "p", GatewayUID: "g", GatewayNamespace: "default", GatewayName: "gw", Metro: "west"}, demandScope)
				if err != nil {
					t.Fatal(err)
				}
				namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-tenant", UID: "shared-ns"}}
				unrelated := object(bindingGVK, namespace.Name, "other-consumer")
				unrelated.SetUID("other-binding")
				otherOwner := object(placementGVK, namespace.Name, endpoint.Name)
				otherOwner.SetUID("other-owner")
				unrelated.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(otherOwner, placementGVK)})
				hub := resourceClient(t, namespace, unrelated).(client.WithWatch)
				driver := &KubernetesDriver{Project: store, RuntimeNamespace: "runtime", Karmada: interceptor.NewClient(hub, interceptor.Funcs{
					Create: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
						if fault == "deny-create" && deliveryGVK(obj) == kind {
							return deny
						}
						if fault == "timeout-recreate" && lostReply && deliveryGVK(obj) == kind {
							obj.SetUID("second-incarnation")
						}
						if err := target.Create(ctx, obj, opts...); err != nil {
							return err
						}
						if lostReply && failReceipt && deliveryGVK(obj) == kind {
							return context.DeadlineExceeded
						}
						return nil
					},
					Get: func(ctx context.Context, target client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if denyRead && deliveryGVK(obj) == kind {
							return deny
						}
						return target.Get(ctx, key, obj, opts...)
					},
					Delete: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						pre := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
						if pre == nil || pre.UID == nil || *pre.UID != obj.GetUID() || pre.ResourceVersion == nil || *pre.ResourceVersion != obj.GetResourceVersion() {
							t.Fatal("unguarded delete")
						}
						if fault == "rollback-failed" && failReceipt && deliveryGVK(obj) == kind {
							return rollbackFailure
						}
						return target.Delete(ctx, obj, opts...)
					},
				})}
				svc := &Service{Demand: driver}
				child := object(kind, driver.RuntimeNamespace, endpoint.Name)
				active := func() error { return driver.syncDemand(ctx, endpoint) }
				if kind == placementGVK {
					child.SetNamespace(namespace.Name)
					child.Object["spec"] = map[string]interface{}{"gatewayRef": "gw", "locationRef": "west"}
					active = func() error { return driver.ensureDemandChild(ctx, endpoint, child) }
				}
				if fault == "timeout-recreate" {
					failReceipt = false
					if err := active(); err != nil {
						t.Fatal(err)
					}
					old := child.DeepCopy()
					if err := hub.Get(ctx, client.ObjectKeyFromObject(child), old); err != nil {
						t.Fatal(err)
					}
					if endpoint.Annotations[demandUIDAnnotation(child)] != string(old.GetUID()) {
						t.Fatal("missing initial UID")
					}
					if err := hub.Delete(ctx, old); err != nil {
						t.Fatal(err)
					}
					if err := driver.markRemoved(ctx, endpoint, child); err != nil {
						t.Fatal(err)
					}
					failReceipt, lostReply = true, true
				}
				wantErr := statusFailure
				if lostReply {
					wantErr = context.DeadlineExceeded
				}
				if fault == "rollback-failed" {
					wantErr = rollbackFailure
				}
				if fault == "deny-create" {
					wantErr = deny
				}
				if err := active(); !errors.Is(err, wantErr) {
					t.Fatalf("injection: %v", err)
				}
				key := client.ObjectKeyFromObject(endpoint)
				endpoint = &connect.ConnectEndpoint{}
				driver = &KubernetesDriver{Project: store, RuntimeNamespace: "runtime", Karmada: driver.Karmada}
				svc.Demand = driver
				if err := store.Get(ctx, key, endpoint); err != nil {
					t.Fatal(err)
				}
				receipt := deliveryReceipt(endpoint, child)
				if receipt == nil || receipt.State != "Planned" || receipt.UID != "" || receipt.AttemptNonce == "" {
					t.Fatalf("not planned: %+v", receipt)
				}
				failReceipt = false
				current := child.DeepCopy()
				if fault != "deny-create" {
					if err := hub.Get(ctx, client.ObjectKeyFromObject(child), current); err != nil {
						t.Fatal(err)
					}
				}
				switch fault {
				case "ambiguous-legacy":
					receipt.AttemptNonce = ""
					if err := store.Status().Update(ctx, endpoint); err != nil {
						t.Fatal(err)
					}
				case "wrong-nonce", "missing-nonce":
					annotations := current.GetAnnotations()
					if fault == "wrong-nonce" {
						annotations[demandNonceAnnotation] = "other-attempt"
					} else {
						delete(annotations, demandNonceAnnotation)
					}
					current.SetAnnotations(annotations)
					if err := hub.Update(ctx, current); err != nil {
						t.Fatal(err)
					}
				case "lost-active", "timeout-active", "timeout-recreate":
					if err := active(); err != nil {
						t.Fatal(err)
					}
					if receipt := deliveryReceipt(endpoint, child); receipt.State != "Created" || receipt.UID != string(current.GetUID()) {
						t.Fatal(receipt)
					}
				case "replaced":
					if err := hub.Delete(ctx, current); err != nil {
						t.Fatal(err)
					}
					current.SetUID("foreign")
					current.SetResourceVersion("")
					if err := hub.Create(ctx, current); err != nil {
						t.Fatal(err)
					}
				case "changed":
					current.Object["spec"].(map[string]interface{})["locationRef"] = "different"
					if kind == demandGVK {
						current.Object["spec"].(map[string]interface{})["location"] = "different"
					}
					if err := hub.Update(ctx, current); err != nil {
						t.Fatal(err)
					}
				case "forbidden-read":
					denyRead = true
				}
				blocked := fault == "changed" || fault == "replaced" || fault == "forbidden-read" || fault == "wrong-nonce" || fault == "missing-nonce" || fault == "ambiguous-legacy"
				if blocked && active() == nil {
					t.Fatal("active accepted unverifiable resource")
				}
				project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "tenant")
				project.SetUID("p")
				gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "g"}}
				customer := resourceClient(t, gateway)
				svc.Root, svc.Namespace, svc.Reconciler = resourceClient(t, project), "service", &Reconciler{Project: store}
				svc.Customer = func(context.Context, string) (client.Client, error) { return customer, nil }
				svc.PresenceNetworks = func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
					return nil, nil
				}
				if err := customer.Delete(ctx, gateway); err != nil {
					t.Fatal(err)
				}
				for range 6 {
					if err := svc.Sweep(ctx); err != nil {
						t.Fatal(err)
					}
					if err := store.Get(ctx, client.ObjectKeyFromObject(endpoint), endpoint); err != nil {
						t.Fatal(err)
					}
				}
				if blocked {
					if endpoint.Spec.Lifecycle != "Deleting" || deliveryReceipt(endpoint, child).State != "Planned" {
						t.Fatal("premature cleanup")
					}
					uid := current.GetUID()
					if err := hub.Get(ctx, client.ObjectKeyFromObject(child), current); err != nil || current.GetUID() != uid {
						t.Fatal("unverified child lost", err)
					}
				} else if endpoint.Spec.Lifecycle != "Retired" || deliveryReceipt(endpoint, child).State != "Removed" {
					t.Fatal("not retired", endpoint.Status)
				}
				for _, kept := range []client.Object{namespace, unrelated} {
					if err := hub.Get(ctx, client.ObjectKeyFromObject(kept), kept); err != nil {
						t.Fatal("unrelated object lost", err)
					}
				}
			})
		}
	}
}
