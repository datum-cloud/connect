package endpoints

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type signalFixture struct {
	t       *testing.T
	project client.Client
	driver  *KubernetesDriver
	name    string
}

func signalSetup(t *testing.T, target string) (*signalFixture, *unstructured.Unstructured) {
	t.Helper()
	endpoint := endpointFixture()
	endpoint.Status.CertificateRef.Name = endpoint.Name
	endpoint.Status.CertificateRef.UID = "certificate-uid"
	request := object(certificateGVK, endpoint.Namespace, endpoint.Name)
	request.SetUID("certificate-uid")
	request.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
	request.Object["spec"] = map[string]interface{}{"issuance": "DNS01", "dnsNames": []interface{}{endpoint.Spec.Hostname}}
	setRequired(request, endpoint.Spec.Hostname, target)
	zone := object(schema.GroupVersionKind{Group: recordGVK.Group, Version: recordGVK.Version, Kind: "DNSZone"}, endpoint.Namespace, "shared")
	zone.Object["spec"] = map[string]interface{}{"domainName": "connect.example.test"}
	project := resourceClient(t, endpoint, request, zone)
	f := &signalFixture{t: t, project: project, name: endpoint.Name}
	f.driver = &KubernetesDriver{Project: project, Domain: "connect.example.test", Zone: "shared"}
	return f, request
}

func setRequired(request *unstructured.Unstructured, hostname, target string) {
	request.Object["status"] = map[string]interface{}{"requiredDNSRecords": []interface{}{map[string]interface{}{"name": "_acme-challenge." + hostname + ".", "type": "CNAME", "content": target}}}
}

func (f *signalFixture) pass() {
	f.t.Helper()
	endpoint := endpointFixture()
	endpoint.Status.CertificateRef.Name = endpoint.Name
	endpoint.Status.CertificateRef.UID = "certificate-uid"
	// The certificate is never Ready here, so a pass ends in the readiness wait
	// after the signal step has run.
	if _, err := f.driver.Certificate(context.Background(), endpoint); err == nil {
		f.t.Fatal("expected the readiness wait")
	}
}

func (f *signalFixture) request() *unstructured.Unstructured {
	f.t.Helper()
	r := object(certificateGVK, "service", f.name)
	if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(r), r); err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *signalFixture) programme(generation int64, status string) {
	f.t.Helper()
	r := object(recordGVK, "service", f.name+"-challenge")
	if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(r), r); err != nil {
		f.t.Fatal(err)
	}
	r.SetGeneration(generation)
	r.Object["status"] = map[string]interface{}{"conditions": []interface{}{map[string]interface{}{"type": "Programmed", "status": status, "observedGeneration": generation}}}
	if err := f.project.Update(context.Background(), r); err != nil {
		f.t.Fatal(err)
	}
}

func (f *signalFixture) signal() string {
	return f.request().GetAnnotations()[dnsRecordsPublishedAnnotation]
}

func TestChallengeSignalWaitsForProgrammedRecord(t *testing.T) {
	f, _ := signalSetup(t, "token-a.delegation.example.test.")
	f.pass()
	if got := f.signal(); got != "" {
		t.Fatalf("signalled before the record was programmed: %q", got)
	}
	f.programme(0, "False")
	f.pass()
	if got := f.signal(); got != "" {
		t.Fatalf("signalled for a record that is not programmed: %q", got)
	}
	f.programme(0, "True")
	f.pass()
	if f.signal() == "" {
		t.Fatal("not signalled once the record was programmed")
	}
}

func TestChallengeSignalIgnoresStaleGeneration(t *testing.T) {
	f, _ := signalSetup(t, "token-a.delegation.example.test.")
	f.pass()
	r := object(recordGVK, "service", f.name+"-challenge")
	if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(r), r); err != nil {
		t.Fatal(err)
	}
	r.SetGeneration(2)
	r.Object["status"] = map[string]interface{}{"conditions": []interface{}{map[string]interface{}{"type": "Programmed", "status": "True", "observedGeneration": int64(1)}}}
	if err := f.project.Update(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	f.pass()
	if got := f.signal(); got != "" {
		t.Fatalf("signalled from a condition of an older generation: %q", got)
	}
}

// A repeat pass, and the pass the signal's own write wakes, make no write.
func TestChallengeSignalIsWrittenOnce(t *testing.T) {
	f, _ := signalSetup(t, "token-a.delegation.example.test.")
	f.pass()
	f.programme(0, "True")
	f.pass()
	first := f.request().GetResourceVersion()
	for i := 0; i < 3; i++ {
		f.pass()
	}
	if got := f.request().GetResourceVersion(); got != first {
		t.Fatalf("repeat passes rewrote the certificate: resourceVersion %s -> %s", first, got)
	}
}

func TestChallengeSignalChangesWithRequiredRecord(t *testing.T) {
	f, _ := signalSetup(t, "token-a.delegation.example.test.")
	f.pass()
	f.programme(0, "True")
	f.pass()
	before := f.signal()
	if before == "" {
		t.Fatal("not signalled")
	}
	// A new order changes the target. The record set is updated, but until the
	// DNS operator programs the new content the old signal stays and no new one
	// is sent.
	request := f.request()
	setRequired(request, endpointFixture().Spec.Hostname, "token-b.delegation.example.test.")
	if err := f.project.Update(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	// The API server bumps the record set's generation on a spec change; the
	// fake does not, so apply the bump here, leaving the old condition behind.
	record := object(recordGVK, "service", f.name+"-challenge")
	if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(record), record); err != nil {
		t.Fatal(err)
	}
	record.SetGeneration(1)
	if err := f.project.Update(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	f.pass()
	if got := f.signal(); got != before {
		t.Fatalf("signal changed before the new record was programmed: %q", got)
	}
	f.programme(1, "True")
	f.pass()
	after := f.signal()
	if after == "" || after == before {
		t.Fatalf("signal did not change with the required record: %q -> %q", before, after)
	}
}
