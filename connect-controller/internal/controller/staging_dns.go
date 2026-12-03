package controller

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

const (
	stagingDomain    = "connect.datum-staging.net"
	stagingName      = "cp-53a4ae5dfe89c5aea13e6b07088da2306597c4c6"
	stagingHost      = stagingName + "." + stagingDomain
	stagingFrontend  = "us-central-1." + stagingDomain
	stagingUID       = "0e782803-d75c-4ba4-bc41-e6b585fd7fd8"
	stagingFinalizer = "connect.datumapis.com/staging-placement-dns"
)

var (
	stagingDNSGroup        = schema.GroupVersion{Group: "dns.networking.miloapis.com", Version: "v1alpha1"}
	stagingChallengeTarget = regexp.MustCompile(`^[a-f0-9]{32}\.acme-validation\.datum-staging\.net$`)
)

func (settings ConsumerPlacement) ValidateStagingDNS() error {
	if (settings.StagingDNS != "active" && settings.StagingDNS != "issue" && settings.StagingDNS != "drain") || settings.Project != "connect-managed-e2e-staging" || settings.Gateway != "edge-unattended-canary" || settings.SourceNamespace != "default" || settings.Location != "us-central-1" || settings.Member != "us-central-1-staging-lab" || settings.Domain != stagingDomain || (!settings.Enabled && settings.StagingDNS != "drain") {
		return fmt.Errorf("staging DNS requires the exact central canary placement configuration")
	}
	return nil
}

func stagingObject(kind schema.GroupVersionKind, name string, spec map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{}}
	obj.SetGroupVersionKind(kind)
	obj.SetName(name)
	obj.SetNamespace("default")
	obj.SetLabels(map[string]string{projectionUID: stagingUID})
	if spec != nil {
		obj.Object["spec"] = spec
	}
	return obj
}

func stagingRecord(suffix, relative, target string) *unstructured.Unstructured {
	return stagingObject(stagingDNSGroup.WithKind("DNSRecordSet"), stagingName+suffix, map[string]any{"dnsZoneRef": map[string]any{"name": stagingDomain}, "recordType": "CNAME", "records": []any{map[string]any{"name": relative, "ttl": int64(60), "cname": map[string]any{"content": target + "."}}}})
}

func stagingChild(ctx context.Context, writer client.Client, desired *unstructured.Unstructured, remove bool) (*unstructured.Unstructured, error) {
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(desired.GroupVersionKind())
	err := writer.Get(ctx, client.ObjectKeyFromObject(desired), current)
	if apierrors.IsNotFound(err) {
		if remove {
			return nil, nil
		}
		return desired, writer.Create(ctx, desired)
	}
	if err != nil {
		return nil, err
	}
	if current.GetLabels()[projectionUID] != stagingUID || current.GetUID() == "" || current.GetResourceVersion() == "" {
		return nil, fmt.Errorf("%s %s lacks verified ownership", current.GetKind(), current.GetName())
	}
	if remove {
		if current.GetDeletionTimestamp() == nil {
			uid, rv := current.GetUID(), current.GetResourceVersion()
			if err := writer.Delete(ctx, current, client.Preconditions{UID: &uid, ResourceVersion: &rv}); client.IgnoreNotFound(err) != nil {
				return nil, err
			}
		}
		return current, nil
	}
	if current.GetDeletionTimestamp() != nil {
		return nil, fmt.Errorf("%s %s is deleting", current.GetKind(), current.GetName())
	}
	if !reflect.DeepEqual(current.Object["spec"], desired.Object["spec"]) {
		if current.GetKind() == "TLSCertificate" {
			return nil, fmt.Errorf("staging certificate identity mismatch")
		}
		current.Object["spec"] = desired.Object["spec"]
		return current, writer.Update(ctx, current)
	}
	return current, nil
}

func (settings ConsumerPlacement) stagingLifecycle(ctx context.Context, project client.Client, projectName string, source *connect.ConnectGatewayPlacement, active bool) (ctrl.Result, bool, error) {
	tracked := controllerutil.ContainsFinalizer(source, stagingFinalizer)
	if !tracked && (settings.StagingDNS == "" || !active || settings.StagingDNS == "drain" || string(source.UID) != stagingUID) {
		return ctrl.Result{}, false, nil
	}
	if err := settings.ValidateStagingDNS(); err != nil {
		return ctrl.Result{}, true, err
	}
	if settings.StagingWriter == nil || !settings.selected(projectName, client.ObjectKeyFromObject(source)) || string(source.UID) != stagingUID || settings.children(projectName, source)[0].GetName() != stagingName {
		return ctrl.Result{}, true, fmt.Errorf("staging DNS writer or source identity mismatch")
	}
	retry := ctrl.Result{RequeueAfter: 10 * time.Second}
	if !tracked {
		controllerutil.AddFinalizer(source, stagingFinalizer)
		return retry, true, project.Update(ctx, source)
	}
	if err := verifyStagingWriter(ctx, settings.StagingWriter); err != nil {
		return retry, true, err
	}
	cert := stagingObject(schema.GroupVersionKind{Group: "certificates.miloapis.com", Version: "v1alpha1", Kind: "TLSCertificate"}, stagingName, map[string]any{"issuance": "DNS01", "dnsNames": []any{stagingHost}})
	route := stagingRecord("-route", stagingName, stagingFrontend)
	challenge := stagingRecord("-challenge", "_acme-challenge."+stagingName, "")
	if !active || settings.StagingDNS == "drain" {
		for _, child := range []*unstructured.Unstructured{route, challenge, cert} {
			current, err := stagingChild(ctx, settings.StagingWriter, child, true)
			if err != nil || current != nil {
				return retry, true, err
			}
		}
		controllerutil.RemoveFinalizer(source, stagingFinalizer)
		return retry, true, project.Update(ctx, source)
	}
	publish, err := settings.stagingIssuance(ctx, cert)
	if !publish {
		_, withdrawErr := stagingChild(ctx, settings.StagingWriter, route, true)
		return retry, true, errors.Join(err, withdrawErr)
	}
	_, err = stagingChild(ctx, settings.StagingWriter, route, false)
	return ctrl.Result{RequeueAfter: time.Minute}, true, err
}

func verifyStagingWriter(ctx context.Context, writer client.Client) error {
	review := &unstructured.Unstructured{}
	review.SetGroupVersionKind(schema.GroupVersionKind{Group: "authentication.k8s.io", Version: "v1", Kind: "SelfSubjectReview"})
	if err := writer.Create(ctx, review); err != nil {
		return fmt.Errorf("verify service Project writer: %w", err)
	}
	name, _, _ := unstructured.NestedString(review.Object, "status", "userInfo", "username")
	uid, _, _ := unstructured.NestedString(review.Object, "status", "userInfo", "uid")
	if name != "connect-endpoint-controller@connect-managed-svc-staging.identity.miloapis.com" || uid != "ae9d44e0-2710-4f42-a48d-1963d27822c7" {
		return fmt.Errorf("unexpected authenticated staging writer")
	}
	return nil
}

func (settings ConsumerPlacement) stagingIssuance(ctx context.Context, desired *unstructured.Unstructured) (bool, error) {
	zone := stagingObject(stagingDNSGroup.WithKind("DNSZone"), stagingDomain, nil)
	if err := settings.StagingWriter.Get(ctx, client.ObjectKeyFromObject(zone), zone); err != nil {
		return false, err
	}
	domain, _, _ := unstructured.NestedString(zone.Object, "spec", "domainName")
	class, _, _ := unstructured.NestedString(zone.Object, "spec", "dnsZoneClassName")
	if domain != stagingDomain || class != "datum-external-global-dns" || zone.GetDeletionTimestamp() != nil {
		return false, fmt.Errorf("unexpected staging DNS zone")
	}
	cert, err := stagingChild(ctx, settings.StagingWriter, desired, false)
	if err != nil {
		return false, err
	}
	records, _, err := unstructured.NestedSlice(cert.Object, "status", "requiredDNSRecords")
	withdrawChallenge := func(reason error) (bool, error) {
		_, withdrawalErr := stagingChild(ctx, settings.StagingWriter, stagingRecord("-challenge", "_acme-challenge."+stagingName, ""), true)
		return false, errors.Join(reason, withdrawalErr)
	}
	if err != nil {
		return withdrawChallenge(err)
	}
	if len(records) == 0 {
		return withdrawChallenge(nil)
	}
	if len(records) != 1 {
		return withdrawChallenge(fmt.Errorf("ambiguous staging challenge"))
	}
	record, _ := records[0].(map[string]any)
	name, _ := record["name"].(string)
	target, _ := record["content"].(string)
	target = strings.TrimSuffix(target, ".")
	if strings.TrimSuffix(name, ".") != "_acme-challenge."+stagingHost || record["type"] != "CNAME" || record["purpose"] != "Certificate" || !stagingChallengeTarget.MatchString(target) {
		return withdrawChallenge(fmt.Errorf("unexpected staging challenge identity"))
	}
	if _, err := stagingChild(ctx, settings.StagingWriter, stagingRecord("-challenge", "_acme-challenge."+stagingName, target), false); err != nil {
		return false, err
	}
	if settings.StagingDNS != "active" {
		return false, nil
	}
	conditions, _, err := unstructured.NestedSlice(cert.Object, "status", "conditions")
	if err != nil {
		return false, err
	}
	for _, raw := range conditions {
		condition, _ := raw.(map[string]any)
		if condition["type"] == "Ready" && condition["status"] == "True" && cert.GetGeneration() > 0 && condition["observedGeneration"] == cert.GetGeneration() {
			revision, _, _ := unstructured.NestedString(cert.Object, "status", "certificateRevision")
			verify := settings.verifyFrontend
			if verify == nil {
				verify = verifyStagingFrontend
			}
			err := verify(ctx, revision)
			return err == nil, err
		}
	}
	return false, nil
}

func verifyStagingFrontend(ctx context.Context, revision string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, stagingFrontend+":443", &tls.Config{ServerName: stagingHost, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		return fmt.Errorf("verify staging frontend: %w", err)
	}
	defer conn.CloseWithError(0, "")
	state := conn.ConnectionState().TLS
	if state.NegotiatedProtocol != "h3" || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return fmt.Errorf("staging frontend did not authenticate")
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != stagingHost || fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)) != revision {
		return fmt.Errorf("staging frontend has not loaded exact issued certificate")
	}
	return nil
}
