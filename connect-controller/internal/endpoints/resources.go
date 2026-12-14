package endpoints

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	galactic "go.datum.net/galactic/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

var certificateGVK = schema.GroupVersionKind{Group: "certificates.miloapis.com", Version: "v1alpha1", Kind: "TLSCertificate"}
var recordGVK = schema.GroupVersionKind{Group: "dns.networking.miloapis.com", Version: "v1alpha1", Kind: "DNSRecordSet"}
var registrationGVK = galactic.GroupVersion.WithKind("MASQUEEndpoint")
var policyGVK = schema.GroupVersionKind{Group: "policy.karmada.io", Version: "v1alpha1", Kind: "PropagationPolicy"}

type KubernetesDriver struct {
	Project client.Client
	// ProjectReader, when set, serves the reads of the service project's
	// TLSCertificate and DNSRecordSet requests from the controller's cache,
	// which already watches them. Writes always go to Project. Nil reads
	// through Project.
	ProjectReader client.Reader
	// zoneVerified holds the shared DNSZones whose domain was confirmed, so a
	// cached-read driver checks each once. The zone is not watched, because
	// the controller has no list or watch on DNSZone.
	zoneVerified sync.Map
	// signalForbidden is set when the cluster refuses the annotation patch,
	// which needs a grant the deployer may leave out.
	signalForbidden atomic.Bool
	Certificates    client.Client
	Karmada         client.Client
	// HubCache, when set, serves the reads of the gateway request, its policy
	// and the authorized keys from the controller's hub cache, which already
	// watches them; see hubCachedKinds. Writes always go to Karmada.
	HubCache client.Reader
	// KarmadaReader reads the hub from the API server, bypassing the cache
	// Karmada may read through. A delete decided from bindings is confirmed
	// with it. Nil reads through Karmada.
	KarmadaReader        client.Reader
	Cells                map[string]client.Client
	CertificateWriterUID string
	CertificateNamespace string
	RuntimeNamespace     string
	// ServingNamespace, when set, is the hub namespace that holds certificate
	// Secrets for demand endpoints, apart from the runtime namespace. New
	// Secrets and their placement policy go there; Secrets already delivered
	// to the runtime namespace stay until removed separately. Empty keeps
	// every Secret in the runtime namespace.
	ServingNamespace string
	Zone             string
	Domain           string
	Now              func() time.Time
	secretRetries    retryBackoff
	scheduleRetries  retryBackoff
	copyRetries      retryBackoff
	// copyPending holds the endpoints whose current Secret is not yet in the
	// serving namespace and that were logged as such.
	copyPending   sync.Map
	ProbeEndpoint func(context.Context, *connect.ConnectEndpoint, ListenerObservation, bool) error

	// TrustReportedState makes readiness depend on what providers report
	// (instance state, applied revisions, forwardingStopped, a lease holder),
	// never on how old a heartbeat or lease renewal is. The cell agent sets it:
	// it trusts its own cell's control plane, and no timer or watch could
	// announce a timestamp growing old.
	TrustReportedState bool
	// Awaiting, when set, is told when evidence for a provider instance was
	// rejected only because its heartbeat or renewal is not after the given
	// time (the instance, its lease or an attachment it vouches for being
	// newer). The cell agent uses it to let the heartbeat that ends the wait
	// wake a round.
	Awaiting func(instance string, after time.Time)
	// AwaitingRenewal, when set, is told when a provider instance was
	// rejected only because its lease ran out: the first renewal after the
	// given time makes it serving again, and the cell agent lets that
	// renewal wake a round.
	AwaitingRenewal func(instance string, after time.Time)
	// WakeAt, when set, is told the time at which evidence rejected for being
	// dated ahead of this clock would pass. Nothing changes when that time
	// arrives, so the cell agent plans one wake for it.
	WakeAt func(time.Time)
}

func object(gvk schema.GroupVersionKind, namespace, name string) *unstructured.Unstructured {
	result := &unstructured.Unstructured{}
	result.SetGroupVersionKind(gvk)
	result.SetNamespace(namespace)
	result.SetName(name)
	return result
}

func owned(endpoint *connect.ConnectEndpoint, resource client.Object) bool {
	return endpoint.UID != "" && resource.GetLabels()[OwnerLabel] == string(endpoint.UID)
}

// projectReader is where the driver reads the service project's requests to
// create or update them: the cache when one is set, the API otherwise.
func (d *KubernetesDriver) projectReader() client.Reader {
	if d.ProjectReader != nil {
		return d.ProjectReader
	}
	return d.Project
}

// liveReader is where the driver reads what it is about to withdraw or
// remove. A cache that has not yet seen an object created a moment ago says
// NotFound, and withdrawal must never treat that as done.
func (d *KubernetesDriver) liveReader() client.Reader { return d.Project }

// ensureRead converges desired in the target cluster, reading what exists from
// reader and writing to target. A cache can miss an object created a moment
// ago; the create then reports it exists, and the object is read from target
// before going on.
func ensureRead(ctx context.Context, reader client.Reader, target client.Client, endpoint *connect.ConnectEndpoint, desired *unstructured.Unstructured) error {
	return ensureOnce(ctx, reader, target, endpoint, desired, true)
}

func ensureOnce(ctx context.Context, reader client.Reader, target client.Client, endpoint *connect.ConnectEndpoint, desired *unstructured.Unstructured, retry bool) error {
	desired.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
	current := object(desired.GroupVersionKind(), desired.GetNamespace(), desired.GetName())
	if err := reader.Get(ctx, client.ObjectKeyFromObject(current), current); err != nil {
		if !apierrors.IsNotFound(err) {
			return err
		}
		err := target.Create(ctx, desired)
		if !apierrors.IsAlreadyExists(err) || !retry {
			return err
		}
		return ensureOnce(ctx, target, target, endpoint, desired, false)
	}
	if !owned(endpoint, current) {
		return fmt.Errorf("resource ownership mismatch: %s", current.GetKind())
	}
	if desired.GroupVersionKind() == certificateGVK {
		_, wantsWriter := desired.Object["spec"].(map[string]interface{})["managedWriterUID"]
		_, hasWriter, err := unstructured.NestedFieldNoCopy(current.Object, "spec", "managedWriterUID")
		if err != nil || wantsWriter != hasWriter {
			return fmt.Errorf("certificate request identity changed")
		}
		for field, value := range desired.Object["spec"].(map[string]interface{}) {
			actual, _, err := unstructured.NestedFieldNoCopy(current.Object, "spec", field)
			if err != nil || !reflect.DeepEqual(actual, value) {
				return fmt.Errorf("certificate request identity changed")
			}
		}
		current.DeepCopyInto(desired)
		return nil
	}
	if reflect.DeepEqual(current.Object["spec"], desired.Object["spec"]) {
		return nil
	}
	if desired.GroupVersionKind() == registrationGVK {
		oldRevision, _, _ := unstructured.NestedInt64(current.Object, "spec", "revision")
		newRevision, _, _ := unstructured.NestedInt64(desired.Object, "spec", "revision")
		if oldRevision >= newRevision {
			return fmt.Errorf("stale registration update")
		}
	}
	current.Object["spec"] = desired.Object["spec"]
	return target.Update(ctx, current)
}

// removeRead deletes an owned resource through target, reading it from reader.
// The delete's UID and resourceVersion preconditions reject a cached copy that
// is out of date.
func removeRead(ctx context.Context, reader client.Reader, target client.Client, endpoint *connect.ConnectEndpoint, resource client.Object) (bool, error) {
	if err := reader.Get(ctx, client.ObjectKeyFromObject(resource), resource); err != nil {
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	}
	if !owned(endpoint, resource) {
		return false, fmt.Errorf("refusing to delete foreign resource")
	}
	uid := resource.GetUID()
	version := resource.GetResourceVersion()
	if err := target.Delete(ctx, resource, &client.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &version}}); client.IgnoreNotFound(err) != nil {
		return false, err
	}
	return false, nil
}

// certificateRefused is the certificates controller declining to issue: the
// request has Accepted=False for its current generation, for a reason that
// does not clear by itself.
type certificateRefused struct{ reason, message string }

func (e *certificateRefused) Error() string {
	return fmt.Sprintf("the certificate request is not accepted (%s): %s", e.reason, e.message)
}

// Unwrap makes a refusal a wait. The certificate request is watched, so its
// being accepted again wakes the endpoint, and retrying on backoff or
// counting a sync failure would add a timer to an event.
func (e *certificateRefused) Unwrap() error { return waiting("%s", e.Error()) }

// transientAcceptance are the Accepted=False reasons the certificates
// controller rechecks on its own: its access review was unavailable or failed
// to evaluate. Every other reason (InvalidSpec, CertificateConflict,
// ManagedAuthorizationDenied, the issuer-mode reasons) stays until the
// request or its surroundings change. Issuing=False/IssuanceFailed is
// cert-manager's retried failure and is not read here.
var transientAcceptance = map[string]bool{"ManagedAuthorizationUnavailable": true, "ManagedAuthorizationEvaluationFailed": true}

// certificateRefusal returns the refusal when the request carries
// Accepted=False for its current generation with a lasting reason.
func certificateRefusal(request *unstructured.Unstructured) *certificateRefused {
	conditions, _, _ := unstructured.NestedSlice(request.Object, "status", "conditions")
	for _, item := range conditions {
		condition, ok := item.(map[string]interface{})
		if !ok || condition["type"] != "Accepted" || condition["status"] != "False" || condition["observedGeneration"] != request.GetGeneration() {
			continue
		}
		reason, _ := condition["reason"].(string)
		if transientAcceptance[reason] {
			return nil
		}
		message, _ := condition["message"].(string)
		return &certificateRefused{reason: reason, message: message}
	}
	return nil
}

func (d *KubernetesDriver) Certificate(ctx context.Context, endpoint *connect.ConnectEndpoint) (Certificate, error) {
	request := object(certificateGVK, endpoint.Namespace, endpoint.Status.CertificateRef.Name)
	spec := map[string]interface{}{"dnsNames": []interface{}{endpoint.Spec.Hostname}, "issuance": "DNS01"}
	if d.CertificateWriterUID != "" {
		spec["managedWriterUID"] = d.CertificateWriterUID
	}
	request.Object["spec"] = spec
	if err := ensureRead(ctx, d.projectReader(), d.Project, endpoint, request); err != nil {
		return Certificate{}, err
	}
	if request.GetUID() == "" {
		return Certificate{}, fmt.Errorf("certificate request has no UID")
	}
	if endpoint.Status.CertificateRef.UID == "" {
		endpoint.Status.CertificateRef.UID = string(request.GetUID())
		if err := d.Project.Status().Update(ctx, endpoint); err != nil {
			return Certificate{}, err
		}
	}
	if endpoint.Status.CertificateRef.UID != string(request.GetUID()) {
		return Certificate{}, fmt.Errorf("certificate UID changed")
	}
	if refused := certificateRefusal(request); refused != nil {
		return Certificate{}, refused
	}
	records, _, err := unstructured.NestedSlice(request.Object, "status", "requiredDNSRecords")
	if err != nil {
		return Certificate{}, err
	}
	if len(records) != 1 {
		return Certificate{}, waiting("waiting for exact challenge CNAME")
	}
	record, ok := records[0].(map[string]interface{})
	if !ok || record["type"] != "CNAME" || strings.TrimSuffix(fmt.Sprint(record["name"]), ".") != "_acme-challenge."+endpoint.Spec.Hostname {
		return Certificate{}, fmt.Errorf("invalid challenge record")
	}
	content, ok := record["content"].(string)
	if !ok || content == "" {
		return Certificate{}, fmt.Errorf("missing challenge target")
	}
	if err := d.record(ctx, endpoint, "challenge", fmt.Sprint(record["name"]), "CNAME", content); err != nil {
		return Certificate{}, err
	}
	// Best effort and error free, so it can never end the pass before the
	// readiness and issued-certificate checks below. It must run before them:
	// the certificate is not Ready until delegation passes, and the signal is
	// what starts that check.
	d.signalChallengePublished(ctx, endpoint, request, fmt.Sprint(record["name"]), content)
	conditions, _, _ := unstructured.NestedSlice(request.Object, "status", "conditions")
	ready := false
	for _, item := range conditions {
		condition, ok := item.(map[string]interface{})
		if ok && condition["type"] == "Ready" && condition["status"] == "True" && condition["observedGeneration"] == request.GetGeneration() {
			ready = true
		}
	}
	if !ready || !request.GetDeletionTimestamp().IsZero() {
		return Certificate{}, waiting("certificate readiness pending")
	}
	revision, _, _ := unstructured.NestedString(request.Object, "status", "certificateRevision")
	if revision == "" {
		return Certificate{}, fmt.Errorf("certificate revision pending")
	}
	secret, leaf, err := d.storedCertificate(ctx, endpoint, revision)
	_ = secret
	if err != nil {
		return Certificate{}, err
	}
	return Certificate{Revision: revision, NotAfter: leaf.NotAfter}, nil
}

func (d *KubernetesDriver) storedCertificate(ctx context.Context, endpoint *connect.ConnectEndpoint, revision string) (*corev1.Secret, *x509.Certificate, error) {
	sum := sha256.Sum256([]byte(endpoint.Status.CertificateRef.UID))
	secret := &corev1.Secret{}
	if err := d.Certificates.Get(ctx, client.ObjectKey{Namespace: d.CertificateNamespace, Name: "tc-" + hex.EncodeToString(sum[:16])}, secret); err != nil {
		return nil, nil, err
	}
	if secret.Labels["certificates.miloapis.com/upstream-uid"] != endpoint.Status.CertificateRef.UID || endpoint.Status.CertificateRef.UID == "" {
		return nil, nil, fmt.Errorf("stored certificate ownership mismatch")
	}
	leaf, err := ValidateCertificate(secret, endpoint.Spec.Hostname, revision, d.Now())
	return secret, leaf, err
}

func ValidateCertificate(secret *corev1.Secret, hostname, revision string, now time.Time) (*x509.Certificate, error) {
	if secret.Type != corev1.SecretTypeTLS {
		return nil, fmt.Errorf("stored certificate is not a TLS Secret")
	}
	pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil || len(pair.Certificate) == 0 {
		return nil, fmt.Errorf("invalid stored key pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("invalid leaf certificate")
	}
	sum := sha256.Sum256(leaf.Raw)
	if hex.EncodeToString(sum[:]) != revision {
		return nil, fmt.Errorf("certificate revision mismatch")
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != hostname || leaf.VerifyHostname(hostname) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate name or validity mismatch")
	}
	return leaf, nil
}

func (d *KubernetesDriver) record(ctx context.Context, endpoint *connect.ConnectEndpoint, suffix, name, recordType, content string) error {
	name = strings.TrimSuffix(name, ".")
	domain := strings.TrimSuffix(d.Domain, ".")
	if err := d.verifyZone(ctx, endpoint.Namespace, domain); err != nil {
		return err
	}
	if !strings.HasSuffix(name, "."+domain) {
		return fmt.Errorf("DNS name outside managed zone")
	}
	resource := object(recordGVK, endpoint.Namespace, endpoint.Name+"-"+suffix)
	resource.Object["spec"] = map[string]interface{}{"dnsZoneRef": map[string]interface{}{"name": d.Zone}, "recordType": recordType, "records": []interface{}{map[string]interface{}{"name": strings.TrimSuffix(name, "."+domain), "ttl": int64(60), strings.ToLower(recordType): map[string]interface{}{"content": content}}}}
	return ensureRead(ctx, d.projectReader(), d.Project, endpoint, resource)
}

// dnsRecordsPublishedAnnotation tells the certificates operator that the
// records in the request's status.requiredDNSRecords are published, so it
// checks delegation now instead of on its slow recheck. The operator treats the
// value as an opaque token and acts on each new one.
const dnsRecordsPublishedAnnotation = "certificates.miloapis.com/dns-records-published"

// signalChallengePublished sets dnsRecordsPublishedAnnotation on the
// certificate request once the challenge DNSRecordSet is programmed at its
// current generation and holds the request's current required CNAME. Before
// that it does nothing, and the operator falls back to its own recheck.
//
// The token hashes the record set's UID, name and target, so it changes when
// the required record changes (a new order or token) or the record set is
// recreated, and is stable otherwise. A request that already carries the token
// is not written, so a repeat pass normally makes no API call; a cache that
// lags the patch can send one identical no-op patch. The signal is an
// optimisation: its errors are logged at V(1) and never returned, and a
// Forbidden answer stops further attempts for every certificate until the
// process restarts, so a permission granted later takes effect only after a
// restart. The write is a merge
// patch of this one annotation. The DNSRecordSet and TLSCertificate watches
// wake the endpoint; the patch's own event finds the token in place and stops.
func (d *KubernetesDriver) signalChallengePublished(ctx context.Context, endpoint *connect.ConnectEndpoint, request *unstructured.Unstructured, name, content string) {
	if d.signalForbidden.Load() {
		return
	}
	recordSet := object(recordGVK, endpoint.Namespace, endpoint.Name+"-challenge")
	if err := d.projectReader().Get(ctx, client.ObjectKeyFromObject(recordSet), recordSet); err != nil {
		if !apierrors.IsNotFound(err) {
			log.FromContext(ctx).V(1).Info("could not read the challenge record to signal its publication", "reason", err.Error())
		}
		return
	}
	if !owned(endpoint, recordSet) || !recordSet.GetDeletionTimestamp().IsZero() || !challengeProgrammed(recordSet, name, content, d.Domain) {
		return
	}
	sum := sha256.Sum256([]byte(string(recordSet.GetUID()) + "\x00" + strings.TrimSuffix(name, ".") + "\x00" + content))
	token := hex.EncodeToString(sum[:8])
	if request.GetAnnotations()[dnsRecordsPublishedAnnotation] == token {
		return
	}
	patch, err := json.Marshal(map[string]interface{}{"metadata": map[string]interface{}{"annotations": map[string]string{dnsRecordsPublishedAnnotation: token}}})
	if err != nil {
		return
	}
	target := object(certificateGVK, request.GetNamespace(), request.GetName())
	if err := d.Project.Patch(ctx, target, client.RawPatch(types.MergePatchType, patch)); err != nil {
		if apierrors.IsForbidden(err) {
			// The grant is optional. Without it the operator's own recheck
			// applies, so stop asking for the life of the process.
			d.signalForbidden.Store(true)
		}
		log.FromContext(ctx).V(1).Info("could not signal the published challenge record", "reason", err.Error())
	}
}

// challengeProgrammed reports whether the record set's current generation was
// programmed by the DNS operator and its spec is the one CNAME the request
// requires.
func challengeProgrammed(recordSet *unstructured.Unstructured, name, content, domain string) bool {
	conditions, _, _ := unstructured.NestedSlice(recordSet.Object, "status", "conditions")
	programmed := false
	for _, item := range conditions {
		condition, ok := item.(map[string]interface{})
		if ok && condition["type"] == "Programmed" && condition["status"] == "True" && condition["observedGeneration"] == recordSet.GetGeneration() {
			programmed = true
		}
	}
	records, _, _ := unstructured.NestedSlice(recordSet.Object, "spec", "records")
	if !programmed || len(records) != 1 {
		return false
	}
	record, ok := records[0].(map[string]interface{})
	if !ok {
		return false
	}
	relative := strings.TrimSuffix(strings.TrimSuffix(name, "."), "."+strings.TrimSuffix(domain, "."))
	got, _, _ := unstructured.NestedString(record, "cname", "content")
	recordType, _, _ := unstructured.NestedString(recordSet.Object, "spec", "recordType")
	return recordType == "CNAME" && record["name"] == relative && got == content
}

// verifyZone checks that the shared DNSZone serves the managed domain. With a
// cached-read driver a confirmed zone is not read again for the life of the
// process: the domain of a zone is not changed in place, and the controller
// cannot watch DNSZone to hear of it.
func (d *KubernetesDriver) verifyZone(ctx context.Context, namespace, domain string) error {
	key := namespace + "/" + d.Zone
	if d.ProjectReader != nil {
		if verified, ok := d.zoneVerified.Load(key); ok && verified == domain {
			return nil
		}
	}
	zone := object(schema.GroupVersionKind{Group: recordGVK.Group, Version: recordGVK.Version, Kind: "DNSZone"}, namespace, d.Zone)
	if err := d.Project.Get(ctx, client.ObjectKeyFromObject(zone), zone); err != nil {
		return err
	}
	zoneDomain, _, _ := unstructured.NestedString(zone.Object, "spec", "domainName")
	if strings.TrimSuffix(zoneDomain, ".") != domain {
		return fmt.Errorf("shared DNSZone domain mismatch")
	}
	d.zoneVerified.Store(key, domain)
	return nil
}

func (d *KubernetesDriver) Route(ctx context.Context, endpoint *connect.ConnectEndpoint, enabled bool) error {
	if enabled {
		if _, err := d.ObserveListener(ctx, endpoint); err != nil {
			return errors.Join(err, d.Route(ctx, endpoint, false))
		}
	}
	return d.publishRoutes(ctx, endpoint, enabled)
}

// publishRoutes converges the hostname's A/AAAA records on the endpoint's
// assignment addresses, or removes them. Callers supply the serving evidence.
func (d *KubernetesDriver) publishRoutes(ctx context.Context, endpoint *connect.ConnectEndpoint, enabled bool) error {
	reader := d.projectReader()
	if !enabled {
		reader = d.liveReader()
	}
	removeRoute := func(suffix string) error {
		done, err := removeRead(ctx, reader, d.Project, endpoint, object(recordGVK, endpoint.Namespace, endpoint.Name+"-"+suffix))
		if err == nil && !done {
			return fmt.Errorf("%s record deletion pending", suffix)
		}
		return err
	}
	addresses := endpoint.Spec.Assignment.Addresses
	families := []struct{ suffix, kind, address string }{{"route-a", "A", addresses.IPv4}, {"route-aaaa", "AAAA", addresses.IPv6}}
	err := removeRoute("route")
	for _, family := range families {
		if !enabled || family.address == "" {
			err = errors.Join(err, removeRoute(family.suffix))
		}
	}
	if err != nil || !enabled {
		return err
	}
	for _, family := range families {
		if family.address != "" {
			if err := d.record(ctx, endpoint, family.suffix, endpoint.Spec.Hostname, family.kind, family.address); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *KubernetesDriver) Apply(ctx context.Context, endpoint *connect.ConnectEndpoint, enabled bool) error {
	if err := d.migrateInventory(ctx, endpoint); err != nil {
		return err
	}
	latest := &connect.ConnectEndpoint{}
	if err := d.Project.Get(ctx, client.ObjectKeyFromObject(endpoint), latest); err != nil {
		return err
	}
	if latest.UID != endpoint.UID || latest.Status.Revision != endpoint.Status.Revision || (enabled && latest.Spec.Lifecycle != "Active") {
		return fmt.Errorf("stale endpoint worker")
	}
	secretName := SecretName(endpoint)
	if enabled {
		stored, _, err := d.storedCertificate(ctx, endpoint, endpoint.Status.CertificateRevision)
		if err != nil {
			return err
		}
		secret := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: d.RuntimeNamespace, Annotations: map[string]string{"masque.galactic.datumapis.com/certificate-revision": endpoint.Status.CertificateRevision}}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: stored.Data[corev1.TLSCertKey], corev1.TLSPrivateKeyKey: stored.Data[corev1.TLSPrivateKeyKey]}}
		if err := d.ensureDeliverySecret(ctx, endpoint, secret); err != nil {
			return err
		}
	}
	registration := object(registrationGVK, d.RuntimeNamespace, endpoint.Name)
	assignment := endpoint.Spec.Assignment
	certificateRevision := endpoint.Status.CertificateRevision
	if !enabled && certificateRevision == "" {
		certificateRevision = strings.Repeat("0", 64)
	}
	registration.Object["spec"] = masqueEndpointSpec(galactic.MASQUEEndpointSpec{Provider: assignment.Provider, Hostname: endpoint.Spec.Hostname, Revision: endpoint.Status.Revision, CertificateRef: galactic.MASQUEEndpointCertificateReference{Name: secretName, Revision: certificateRevision}, Enabled: enabled})
	if err := d.ensureDelivery(ctx, endpoint, registration); err != nil {
		return err
	}
	return d.applyPolicy(ctx, endpoint)
}

func (d *KubernetesDriver) applyPolicy(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	policy := object(policyGVK, d.RuntimeNamespace, endpoint.Name)
	selectors := []interface{}{map[string]interface{}{"apiVersion": registrationGVK.GroupVersion().String(), "kind": registrationGVK.Kind, "name": endpoint.Name}}
	for _, name := range secretNames(endpoint) {
		selectors = append(selectors, map[string]interface{}{"apiVersion": "v1", "kind": "Secret", "name": name})
	}
	policy.Object["spec"] = map[string]interface{}{"resourceSelectors": selectors, "propagateDeps": false, "placement": map[string]interface{}{"clusterAffinity": map[string]interface{}{"clusterNames": []interface{}{endpoint.Spec.Assignment.Cell}}}}
	return d.ensureDelivery(ctx, endpoint, policy)
}

func SecretName(endpoint *connect.ConnectEndpoint) string {
	if endpoint.Status.CertificateRevision == "" {
		return endpoint.Name + "-tls"
	}
	return endpoint.Name + "-" + endpoint.Status.CertificateRevision
}

func (d *KubernetesDriver) Prune(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	if err := d.migrateInventory(ctx, endpoint); err != nil {
		return err
	}
	for _, name := range secretNames(endpoint) {
		if name == SecretName(endpoint) {
			continue
		}
		done, err := d.removeSecret(ctx, endpoint, name)
		if err != nil {
			return err
		}
		if !done {
			return fmt.Errorf("previous delivered certificate removal pending")
		}
	}
	if err := d.applyPolicy(ctx, endpoint); err != nil {
		return err
	}
	for _, receipt := range endpoint.Status.DeliveryReceipts {
		if receipt.State != "Removed" && (receipt.State != "Created" || receipt.UID == "") {
			return fmt.Errorf("delivery inventory is not fully bound")
		}
	}
	return nil
}

func (d *KubernetesDriver) removeSecret(ctx context.Context, endpoint *connect.ConnectEndpoint, name string) (bool, error) {
	cell := d.Cells[endpoint.Spec.Assignment.Cell]
	if cell == nil {
		return false, fmt.Errorf("selected cell unavailable")
	}
	secret := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Namespace: d.RuntimeNamespace, Name: name}}
	done, err := d.removeDeliveryResource(ctx, endpoint, secret)
	if err != nil || !done {
		return false, err
	}
	err = cell.Get(ctx, client.ObjectKeyFromObject(secret), secret)
	if apierrors.IsNotFound(err) {
		return true, d.markRemoved(ctx, endpoint, secret)
	}
	return false, err
}

func (d *KubernetesDriver) Probe(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	return d.probe(ctx, endpoint, false)
}

func (d *KubernetesDriver) ProbePrevious(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	return d.probe(ctx, endpoint, true)
}

func (d *KubernetesDriver) probe(ctx context.Context, endpoint *connect.ConnectEndpoint, previous bool) error {
	if d.ProbeEndpoint == nil {
		return fmt.Errorf("external probe is not configured")
	}
	before, err := d.ObserveListener(ctx, endpoint)
	if err != nil {
		return err
	}
	_, err = d.ServingView(ctx, endpoint, previous)
	if err != nil {
		return err
	}
	if err := d.ProbeEndpoint(ctx, endpoint, before, previous); err != nil {
		return err
	}
	if _, err := d.ServingView(ctx, endpoint, previous); err != nil {
		return err
	}
	after, err := d.ObserveListener(ctx, endpoint)
	if err != nil {
		return err
	}
	if before != after {
		return fmt.Errorf("listener changed during external verification")
	}
	return nil
}

func (d *KubernetesDriver) RemoveDelivery(ctx context.Context, endpoint *connect.ConnectEndpoint) (bool, error) {
	if err := d.migrateInventory(ctx, endpoint); err != nil {
		return false, err
	}
	cell := d.Cells[endpoint.Spec.Assignment.Cell]
	if cell == nil {
		return false, fmt.Errorf("selected cell unavailable")
	}
	for _, resource := range []client.Object{object(registrationGVK, d.RuntimeNamespace, endpoint.Name)} {
		done, err := d.removeDeliveryResource(ctx, endpoint, resource)
		if err != nil || !done {
			return false, err
		}
		if err := cell.Get(ctx, client.ObjectKeyFromObject(resource), resource); !apierrors.IsNotFound(err) {
			if err != nil {
				return false, err
			}
			return false, nil
		}
		if err := d.markRemoved(ctx, endpoint, resource); err != nil {
			return false, err
		}
	}
	for _, name := range inventorySecretNames(endpoint, true) {
		done, err := d.removeSecret(ctx, endpoint, name)
		if err != nil || !done {
			return false, err
		}
	}
	policy := object(policyGVK, d.RuntimeNamespace, endpoint.Name)
	done, err := d.removeDeliveryResource(ctx, endpoint, policy)
	if err != nil || !done {
		return false, err
	}
	return true, d.markRemoved(ctx, endpoint, policy)
}

func (d *KubernetesDriver) RemoveCertificate(ctx context.Context, endpoint *connect.ConnectEndpoint) (bool, error) {
	if endpoint.Status.CertificateRef.Name != "" {
		done, err := removeRead(ctx, d.liveReader(), d.Project, endpoint, object(certificateGVK, endpoint.Namespace, endpoint.Status.CertificateRef.Name))
		if err != nil || !done {
			return false, err
		}
	}
	if endpoint.Status.CertificateRef.UID != "" {
		sum := sha256.Sum256([]byte(endpoint.Status.CertificateRef.UID))
		secret := &corev1.Secret{}
		err := d.Certificates.Get(ctx, client.ObjectKey{Namespace: d.CertificateNamespace, Name: "tc-" + hex.EncodeToString(sum[:16])}, secret)
		if !apierrors.IsNotFound(err) {
			return false, err
		}
	}
	return removeRead(ctx, d.liveReader(), d.Project, endpoint, object(recordGVK, endpoint.Namespace, endpoint.Name+"-challenge"))
}
