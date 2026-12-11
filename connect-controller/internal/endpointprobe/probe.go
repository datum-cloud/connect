package endpointprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"golang.org/x/net/http2"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type Server struct {
	Project          client.Reader
	Driver           *endpoints.KubernetesDriver
	Namespace        string
	RuntimeNamespace string
	Domain           string
	Capacity         []endpoints.Capacity
	Check            func(context.Context, string, string, []string, connect.EndpointAddresses) error
}

func (server *Server) Handler() http.Handler {
	semaphore := make(chan struct{}, 8)
	mux := http.NewServeMux()
	handle := func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		select {
		case semaphore <- struct{}{}:
			defer func() { <-semaphore }()
		default:
			http.Error(writer, "probe capacity exceeded", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 4*time.Second)
		defer cancel()
		name := request.PathValue("name")
		if request.URL.RawQuery != "" || request.PathValue("namespace") != server.RuntimeNamespace || len(validation.IsDNS1123Subdomain(name)) != 0 {
			http.Error(writer, "invalid probe request", http.StatusBadRequest)
			return
		}
		report, err := server.observe(ctx, name, request.Pattern == "GET /endpoints/{namespace}/{name}/previous")
		if err != nil {
			http.Error(writer, "endpoint verification failed", http.StatusServiceUnavailable)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(report)
	}
	mux.HandleFunc("GET /endpoints/{namespace}/{name}", handle)
	mux.HandleFunc("GET /endpoints/{namespace}/{name}/previous", handle)
	return mux
}

func (server *Server) observe(ctx context.Context, name string, previous bool) (*endpoints.ProbeReport, error) {
	endpoint := &connect.ConnectEndpoint{}
	key := client.ObjectKey{Namespace: server.Namespace, Name: name}
	if err := server.Project.Get(ctx, key, endpoint); err != nil {
		return nil, err
	}
	if endpoint.UID == "" || endpoint.DeletionTimestamp != nil || endpoint.Spec.Lifecycle != "Active" || endpoint.Status.Revision <= 0 || endpoint.Status.CertificateRevision == "" {
		return nil, fmt.Errorf("inactive reservation")
	}
	hostname := endpoint.Spec.Hostname
	if server.Domain == "" || hostname == server.Domain || !strings.HasSuffix(hostname, "."+server.Domain) || len(validation.IsDNS1123Subdomain(hostname)) != 0 {
		return nil, fmt.Errorf("untrusted hostname")
	}
	matches := 0
	for _, capacity := range server.Capacity {
		if capacity.Metro == endpoint.Spec.Metro && capacity.Assignment == endpoint.Spec.Assignment {
			matches++
		}
	}
	if matches != 1 {
		return nil, fmt.Errorf("untrusted placement")
	}
	view, err := server.Driver.ServingView(ctx, endpoint, previous)
	if err != nil {
		return nil, err
	}
	before, err := server.Driver.ObserveListener(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	check := server.Check
	if check == nil {
		check = CheckPublicEndpoint
	}
	revisions := []string{view.Status.CertificateRevision}
	if previous {
		revisions = append(revisions, endpoint.Status.CertificateRevision)
	}
	if err := check(ctx, hostname, endpoint.Spec.Assignment.Frontend, revisions, endpoint.Spec.Assignment.Addresses); err != nil {
		return nil, err
	}
	current := &connect.ConnectEndpoint{}
	if err := server.Project.Get(ctx, key, current); err != nil {
		return nil, err
	}
	if current.UID != endpoint.UID || current.DeletionTimestamp != nil || !reflect.DeepEqual(current.Spec, endpoint.Spec) || current.Status.Revision != endpoint.Status.Revision || current.Status.CertificateRevision != endpoint.Status.CertificateRevision {
		return nil, fmt.Errorf("reservation changed during observation")
	}
	current, err = server.Driver.ServingView(ctx, current, previous)
	if err != nil {
		return nil, err
	}
	if current.Status.Revision != view.Status.Revision || current.Status.CertificateRevision != view.Status.CertificateRevision {
		return nil, fmt.Errorf("serving revision changed during observation")
	}
	after, err := server.Driver.ObserveListener(ctx, current)
	if err != nil {
		return nil, err
	}
	if before != after {
		return nil, fmt.Errorf("listener changed during observation")
	}
	report := &endpoints.ProbeReport{AddressChecks: endpoints.VerifiedAddressChecks(current.Spec.Assignment.Addresses), Kind: "ListenerReachability", EndpointUID: string(current.UID), Assignment: current.Spec.Assignment, Listener: after, EndpointRef: endpoints.ProbeEndpointReference{Namespace: server.RuntimeNamespace, Name: name}, Hostname: hostname, Revision: endpoint.Status.Revision, CertificateRevision: endpoint.Status.CertificateRevision, Cell: current.Spec.Assignment.Cell, CheckedAt: time.Now().UTC(), HTTP2: true, HTTP3: true, DNS: true}
	if previous {
		report.PreviousRevision, report.PreviousCertificateRevision = view.Status.Revision, view.Status.CertificateRevision
	}
	return report, nil
}

type resolver interface {
	LookupCNAME(context.Context, string) (string, error)
	LookupHost(context.Context, string) ([]string, error)
}

func verifyDNS(ctx context.Context, resolver resolver, hostname, frontend string, expectedAddresses connect.EndpointAddresses) error {
	canonical, err := resolver.LookupCNAME(ctx, hostname)
	if err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSuffix(canonical, "."), strings.TrimSuffix(hostname, ".")) {
		addresses, err := resolver.LookupHost(ctx, hostname)
		if err != nil {
			return err
		}
		return endpoints.MatchPublicAddresses(addresses, expectedAddresses)
	}
	expected, err := resolver.LookupCNAME(ctx, frontend)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSuffix(canonical, "."), strings.TrimSuffix(expected, ".")) {
		return fmt.Errorf("DNS frontend differs")
	}
	for _, name := range []string{hostname, frontend} {
		addresses, err := resolver.LookupHost(ctx, name)
		if err != nil {
			return err
		}
		if err := endpoints.MatchPublicAddresses(addresses, expectedAddresses); err != nil {
			return err
		}
	}
	return nil
}

func CheckPublicEndpoint(ctx context.Context, hostname, frontend string, revisions []string, expectedAddresses connect.EndpointAddresses) error {
	if err := verifyDNS(ctx, net.DefaultResolver, hostname, frontend, expectedAddresses); err != nil {
		return err
	}
	return CheckPublicListener(ctx, hostname, revisions, expectedAddresses)
}

// CheckPublicListener connects to each public address on port 443 with the
// hostname as SNI and authority, requires a certificate chain the system
// trust store accepts whose leaf is one of revisions, and expects the MASQUE
// responses: 405 over HTTP/3 and 400 over HTTP/2. It does not resolve the
// hostname, so it can run before the hostname's records are published.
//
// Only public addresses pass: RFC 1918, shared address space (100.64.0.0/10)
// and unique local IPv6 addresses (fc00::/7) are refused before any dial.
func CheckPublicListener(ctx context.Context, hostname string, revisions []string, expectedAddresses connect.EndpointAddresses) error {
	return checkPublicListener(ctx, hostname, revisions, expectedAddresses, func(address string) string { return net.JoinHostPort(address, "443") }, nil)
}

// sharedAddressSpace is RFC 6598's carrier-grade NAT range.
var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// checkPublicListener is CheckPublicListener with the dial target of each
// address and the trusted roots (nil for the system store) as parameters, so
// tests can point it at local listeners.
func checkPublicListener(ctx context.Context, hostname string, revisions []string, expectedAddresses connect.EndpointAddresses, target func(string) string, roots *x509.CertPool) error {
	addresses, err := endpoints.PublicAddresses(expectedAddresses)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		parsed := netip.MustParseAddr(address)
		if parsed.IsPrivate() || sharedAddressSpace.Contains(parsed) {
			return fmt.Errorf("listener address %s is not public", address)
		}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: hostname, RootCAs: roots, VerifyConnection: verifyRevision(revisions...)}
	for _, address := range addresses {
		if err := checkProtocolsAt(ctx, hostname, target(address), tlsConfig); err != nil {
			return err
		}
	}
	return nil
}

func verifyRevision(revisions ...string) func(tls.ConnectionState) error {
	return func(connection tls.ConnectionState) error {
		if len(connection.VerifiedChains) == 0 || len(connection.PeerCertificates) == 0 {
			return fmt.Errorf("unverified certificate")
		}
		digest := sha256.Sum256(connection.PeerCertificates[0].Raw)
		if !slices.Contains(revisions, hex.EncodeToString(digest[:])) {
			return fmt.Errorf("certificate revision differs")
		}
		return nil
	}
}

func checkProtocols(ctx context.Context, authority string, tlsConfig *tls.Config) error {
	return checkProtocolsAt(ctx, authority, "", tlsConfig)
}

func checkProtocolsAt(ctx context.Context, authority, address string, tlsConfig *tls.Config) error {
	h2Transport := &http2.Transport{TLSClientConfig: tlsConfig.Clone()}
	defer h2Transport.CloseIdleConnections()
	h3Transport := &http3.Transport{TLSClientConfig: tlsConfig.Clone()}
	defer h3Transport.Close()
	if address != "" {
		h2Transport.DialTLSContext = func(ctx context.Context, network, _ string, config *tls.Config) (net.Conn, error) {
			return (&tls.Dialer{Config: config}).DialContext(ctx, network, address)
		}
		h3Transport.Dial = func(ctx context.Context, _ string, config *tls.Config, options *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, address, config, options)
		}
	}
	for _, protocol := range []struct {
		transport     http.RoundTripper
		major, status int
	}{{h3Transport, 3, http.StatusMethodNotAllowed}, {h2Transport, 2, http.StatusBadRequest}} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+authority+"/.well-known/masque/ip/*/*/", nil)
		if err != nil {
			return err
		}
		response, err := protocol.transport.RoundTrip(request)
		if err != nil {
			return err
		}
		_ = response.Body.Close()
		if response.ProtoMajor != protocol.major || response.StatusCode != protocol.status {
			return fmt.Errorf("unexpected endpoint protocol response")
		}
	}
	return nil
}
