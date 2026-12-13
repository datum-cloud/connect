package endpoints

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

func reflectionValue(value lua.LValue) any {
	switch typed := value.(type) {
	case *lua.LTable:
		result := map[string]any{}
		typed.ForEach(func(key, item lua.LValue) { result[key.String()] = reflectionValue(item) })
		return result
	case lua.LNumber:
		return float64(typed)
	default:
		return typed.String()
	}
}

func TestReflectedCapacityLifecycle(t *testing.T) {
	raw, err := os.ReadFile("../../config/components/capacity-reflection/reflection.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var resource struct {
		Spec struct {
			Customizations struct{ StatusReflection struct{ LuaScript string } }
		}
	}
	if err := yaml.UnmarshalStrict(raw, &map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &resource); err != nil {
		t.Fatal(err)
	}
	vm := lua.NewState()
	defer vm.Close()
	if err := vm.DoString(resource.Spec.Customizations.StatusReflection.LuaScript); err != nil {
		t.Fatal(err)
	}
	endpoint := endpointFixture()
	endpoint.Annotations[allocationScopeAnnotation] = demandScope
	endpoint.Spec.Assignment = connect.EndpointAssignment{}
	endpoint.Name = Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro)
	source := object(demandGVK, "masque-system", endpoint.Name)
	source.SetUID("source-a")
	source.Object["spec"] = map[string]any{"location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	source.SetCreationTimestamp(metav1.NewTime(now.Add(-3 * time.Minute)))
	endpoint.Status.DeliveryReceipts = []connect.EndpointDeliveryReceipt{{State: "Created", APIVersion: source.GetAPIVersion(), Kind: source.GetKind(), Namespace: source.GetNamespace(), Name: source.GetName(), UID: "source-a"}}
	placement := capacityPlacement{Cell: "cell-a", Location: "dfw", BindingID: "binding-a", WorkID: "work-a", CurrentSince: now.Add(-2 * time.Minute)}
	vm.SetGlobal("name", lua.LString(endpoint.Name))
	vm.SetGlobal("hostname", lua.LString(endpoint.Spec.Hostname))
	fixture := `obj={metadata={uid='member-a',generation=3,creationTimestamp='2026-01-01T11:58:00Z',name=name,namespace='masque-system',annotations={['resourcetemplate.karmada.io/uid']='source-a'},labels={['resourcebinding.karmada.io/permanent-id']='binding-a',['work.karmada.io/permanent-id']='work-a'}},spec={location='dfw',hostname=hostname},status={phase='CapacityVerified',observedRequestUID='member-a',observedGeneration=3,observedAt='2026-01-01T12:00:00Z',capacity={listenerGeneration=2,listenerResourceVersion='opaque',assignment={cell='cell-a',provider='shared',providerUID='provider-uid',frontend='a.example.test',addresses={ipv4='192.0.2.10'},listenerRef={namespace='masque',name='public',uid='listener-uid',tcpBackendPort=8443,udpBackendPort=8443,serviceRef={namespace='ingress',name='public',uid='service-uid'}}}}}}`
	reflect := func(change string) json.RawMessage {
		t.Helper()
		if err := vm.DoString(fixture + "\n" + change + "\nresult=ReflectStatus(obj)"); err != nil {
			t.Fatal(err)
		}
		result, err := json.Marshal(reflectionValue(vm.GetGlobal("result")))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	good := reflect("")
	verify := func(raw json.RawMessage, at time.Time) *reflectedCapacity {
		return verifyReflectedCapacity(endpoint, source, placement, raw, at)
	}
	// An identity-only placement (demand mode) judges a report by neither its
	// age nor when this controller began watching the placement, so what
	// rejects one from an earlier placement epoch is identity: the binding and
	// work it was written under, the member UID and generation it observed,
	// and the source delivery.
	t.Run("earlier placement epoch", func(t *testing.T) {
		later := placement
		later.IdentityOnly = true
		later.CurrentSince = now.Add(time.Hour) // the report predates this epoch
		for _, tc := range []struct {
			name, change string
			accept       bool
		}{
			{"same identity", "", true},
			{"earlier binding", "obj.metadata.labels['resourcebinding.karmada.io/permanent-id']='binding-prev'", false},
			{"earlier work", "obj.metadata.labels['work.karmada.io/permanent-id']='work-prev'", false},
			{"earlier member", "obj.metadata.uid='member-prev'", false},
			{"earlier member generation", "obj.metadata.generation=2", false},
			{"earlier source delivery", "obj.metadata.annotations['resourcetemplate.karmada.io/uid']='source-prev'", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := reflect(tc.change)
				if accepted := verifyReflectedCapacity(endpoint, source, later, raw, now.Add(time.Hour)) != nil; accepted != tc.accept {
					t.Fatalf("accepted = %t, want %t: %s", accepted, tc.accept, raw)
				}
			})
		}
	})
	t.Run("creation boundary", func(t *testing.T) {
		for _, tc := range []struct {
			name, change string
			accept       bool
		}{
			{"same second, current identity", "", true},
			{"one second earlier, current identity", "obj.metadata.creationTimestamp='2026-01-01T11:56:59Z'", false},
			{"same second, wrong source", "obj.metadata.annotations['resourcetemplate.karmada.io/uid']='source-b'", false},
			{"same second, wrong binding", "obj.metadata.labels['resourcebinding.karmada.io/permanent-id']='binding-b'", false},
			{"same second, wrong work", "obj.metadata.labels['work.karmada.io/permanent-id']='work-b'", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				raw := reflect("obj.metadata.creationTimestamp='2026-01-01T11:57:00Z'\n" + tc.change)
				if accepted := verify(raw, now) != nil; accepted != tc.accept {
					t.Fatalf("accepted = %t, want %t: %s", accepted, tc.accept, raw)
				}
			})
		}
	})
	if capacity := verify(good, now.Add(time.Minute-time.Nanosecond)); capacity == nil || capacity.ListenerResourceVersion != "opaque" {
		t.Fatalf("valid wire observation rejected: %s", good)
	}
	if verify(good, now.Add(time.Minute)) != nil || verify(good, now.Add(-time.Nanosecond)) != nil {
		t.Fatal("freshness boundary accepted")
	}
	for reason, change := range map[string]string{"pending": "obj.status.phase='Pending'", "member replaced": "obj.metadata.uid='member-b'", "member generation advanced": "obj.metadata.generation=4", "member deleting": "obj.metadata.deletionTimestamp='now'", "no status": "obj.status=nil"} {
		t.Run(reason, func(t *testing.T) {
			raw := reflect(change)
			if string(raw) != `{"phase":"Pending"}` || verify(raw, now) != nil {
				t.Fatalf("not withdrawn: %s", raw)
			}
		})
	}
	for reason, change := range map[string]string{"source annotation": "obj.metadata.annotations={}", "binding replaced": "obj.metadata.labels['resourcebinding.karmada.io/permanent-id']='binding-b'", "work replaced": "obj.metadata.labels['work.karmada.io/permanent-id']='work-b'", "wrong member": "obj.status.capacity.assignment.cell='cell-b'", "wrong Location": "obj.spec.location='other'", "wrong hostname": "obj.spec.hostname='other'", "predates delivery": "obj.metadata.creationTimestamp='2026-01-01T11:56:00Z'", "predates member": "obj.status.observedAt='2026-01-01T11:57:59Z'", "missing service pin": "obj.status.capacity.assignment.listenerRef.serviceRef.uid=nil"} {
		t.Run(reason, func(t *testing.T) {
			if verify(reflect(change), now) != nil {
				t.Fatal("accepted invalid evidence")
			}
		})
	}
	t.Run("serving", func(t *testing.T) {
		digest, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
		vm.SetGlobal("secret", lua.LString(DemandSecretName(endpoint.Name, digest)))
		served := fmt.Sprintf("obj.spec.revision=2; obj.spec.certificateRef={name=secret, revision='%s'}; obj.status.phase='Serving'; obj.status.serving={revision=2, certificateRevision='%s'}", digest, digest)
		source.Object["spec"] = map[string]any{"location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname, "revision": int64(2), "certificateRef": map[string]any{"name": DemandSecretName(endpoint.Name, digest), "revision": digest}}
		defer func() {
			source.Object["spec"] = map[string]any{"location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname}
		}()
		raw := reflect(served)
		if serving := verifyReflectedServing(endpoint, source, placement, raw, now); serving == nil || serving.Revision != 2 || serving.CertificateRevision != digest || !serving.ExpiresAt.Equal(now.Add(time.Minute)) {
			t.Fatalf("valid serving evidence rejected: %s", raw)
		}
		if verify(raw, now) == nil {
			t.Fatal("serving evidence lost capacity")
		}
		if verify(good, now) == nil || verifyReflectedServing(endpoint, source, placement, good, now) != nil {
			t.Fatal("capacity-only evidence misread as serving")
		}
		blocked := reflect(served + "; obj.status.phase='CapacityVerified'; obj.status.serving=nil; obj.status.reason='ProviderPending'")
		if verify(blocked, now) == nil || verifyReflectedServing(endpoint, source, placement, blocked, now) != nil {
			t.Fatalf("blocked evidence: %s", blocked)
		}
		failed := reflect(served + "; obj.status.phase='CapacityVerified'; obj.status.serving=nil; obj.status.reason='ProviderError'; obj.status.message='provider instance ei-a reports an error: bad key'")
		if state := verifyReflectedState(endpoint, source, placement, failed, now); state == nil || state.Reason != ReasonProviderError || state.Message != "provider instance ei-a reports an error: bad key" {
			t.Fatalf("provider message not reflected: %s", failed)
		}
		for reason, change := range map[string]string{"no proof": "obj.status.serving=nil", "older revision served": "obj.status.serving.revision=1", "other certificate served": fmt.Sprintf("obj.status.serving.certificateRevision='%s'", other), "no certificate": "obj.spec.certificateRef=nil"} {
			if raw := reflect(served + "; " + change); string(raw) != `{"phase":"Pending"}` {
				t.Fatalf("%s not withdrawn: %s", reason, raw)
			}
		}
		for reason, mutate := range map[string]func(map[string]any){
			"hub revision advanced": func(spec map[string]any) { spec["revision"] = int64(3) },
			"hub certificate rotated": func(spec map[string]any) {
				spec["certificateRef"] = map[string]any{"name": DemandSecretName(endpoint.Name, other), "revision": other}
			},
			"hub certificate withdrawn": func(spec map[string]any) { delete(spec, "certificateRef") },
		} {
			current := source.Object["spec"]
			spec := map[string]any{}
			for key, value := range current.(map[string]any) {
				spec[key] = value
			}
			mutate(spec)
			source.Object["spec"] = spec
			if verifyReflectedServing(endpoint, source, placement, raw, now) != nil || verify(raw, now) == nil {
				t.Fatalf("%s: stale serving evidence accepted or capacity lost", reason)
			}
			source.Object["spec"] = current
		}
		if verifyReflectedServing(endpoint, source, placement, raw, now.Add(time.Minute)) != nil {
			t.Fatal("expired serving evidence accepted")
		}
	})
	// Demand evidence is judged by identity, not by age: a report ten minutes
	// old, with matching identity, still counts, and so does one when the
	// placement carries no start time. Legacy rules are unchanged.
	t.Run("identity only", func(t *testing.T) {
		identity := placement
		identity.IdentityOnly = true
		if verify(good, now.Add(10*time.Minute)) != nil {
			t.Fatal("legacy mode accepted a report ten minutes old")
		}
		if capacity := verifyReflectedCapacity(endpoint, source, identity, good, now.Add(10*time.Minute)); capacity == nil || capacity.ListenerResourceVersion != "opaque" {
			t.Fatal("identity-only mode rejected a ten minute old report with matching identity")
		}
		identity.CurrentSince = time.Time{}
		if verifyReflectedCapacity(endpoint, source, identity, good, now) == nil {
			t.Fatal("identity-only mode rejected a report because the placement has no start time")
		}
		// A cell clock ahead of the controller's does not discard a report.
		future := reflect("obj.status.observedAt='2026-01-01T12:00:30Z'")
		if verifyReflectedCapacity(endpoint, source, identity, future, now) == nil {
			t.Fatal("identity-only mode rejected a report stamped 30s in the future")
		}
		if verify(future, now) != nil {
			t.Fatal("legacy mode accepted a report stamped in the future")
		}
		identity.CurrentSince = now
		if verifyReflectedCapacity(endpoint, source, identity, reflect("obj.metadata.labels['resourcebinding.karmada.io/permanent-id']='binding-b'"), now.Add(10*time.Minute)) != nil {
			t.Fatal("identity-only mode accepted another binding's report")
		}
	})
	placement.CurrentSince = now.Add(time.Nanosecond)
	if verify(good, now.Add(time.Second)) != nil {
		t.Fatal("accepted evidence from before reselection")
	}
	placement.CurrentSince = now
	source.SetUID("source-b")
	if verify(good, now) != nil {
		t.Fatal("accepted removed source")
	}
	endpoint.Status.DeliveryReceipts[0].UID = "source-b"
	if verify(good, now) != nil {
		t.Fatal("replayed prior source observation with new receipt")
	}
}
