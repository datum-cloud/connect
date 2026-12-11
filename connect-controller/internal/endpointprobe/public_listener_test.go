package endpointprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	connect "go.datum.net/connect-controller/api/v1alpha1"
)

// TestCheckPublicListener drives the demand reachability check end to end
// against a local HTTP/2 and HTTP/3 listener standing in for the public
// addresses: it passes only with a trusted chain, the expected leaf and the
// MASQUE responses on both transports, and refuses non-public addresses
// before dialing.
func TestCheckPublicListener(t *testing.T) {
	public := connect.EndpointAddresses{IPv4: "192.0.2.10", IPv6: "2001:db8::10"}
	for _, scenario := range []struct {
		name      string
		addresses connect.EndpointAddresses
		h2, h3    int
		untrusted bool
		wrongLeaf bool
		wantErr   string
	}{
		{name: "valid", addresses: public},
		{name: "untrusted-certificate", addresses: public, untrusted: true, wantErr: "certificate"},
		{name: "wrong-leaf", addresses: public, wrongLeaf: true, wantErr: "certificate revision differs"},
		{name: "wrong-h2-status", addresses: public, h2: http.StatusOK, wantErr: "unexpected endpoint protocol response"},
		{name: "wrong-h3-status", addresses: public, h3: http.StatusOK, wantErr: "unexpected endpoint protocol response"},
		{name: "rfc1918", addresses: connect.EndpointAddresses{IPv4: "10.1.2.3"}, wantErr: "not public"},
		{name: "shared-address-space", addresses: connect.EndpointAddresses{IPv4: "100.64.0.1"}, wantErr: "not public"},
		{name: "unique-local", addresses: connect.EndpointAddresses{IPv6: "fd00::1"}, wantErr: "not public"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Host != "example.com" || request.URL.Path != "/.well-known/masque/ip/*/*/" {
					t.Errorf("unexpected request %s %s", request.Host, request.URL.Path)
				}
				status := http.StatusBadRequest
				if scenario.h2 != 0 {
					status = scenario.h2
				}
				if request.ProtoMajor == 3 {
					status = http.StatusMethodNotAllowed
					if scenario.h3 != 0 {
						status = scenario.h3
					}
				}
				writer.WriteHeader(status)
			})
			tcp := httptest.NewUnstartedServer(handler)
			tcp.EnableHTTP2 = true
			tcp.StartTLS()
			defer tcp.Close()
			udp, err := net.ListenPacket("udp", tcp.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			quic := &http3.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: tcp.TLS.Certificates, MinVersion: tls.VersionTLS13}}
			defer quic.Close()
			go func() { _ = quic.Serve(udp) }()

			digest := sha256.Sum256(tcp.Certificate().Raw)
			revision := hex.EncodeToString(digest[:])
			if scenario.wrongLeaf {
				revision = strings.Repeat("0", len(revision))
			}
			roots := x509.NewCertPool()
			roots.AddCert(tcp.Certificate())
			if scenario.untrusted {
				roots = x509.NewCertPool()
			}
			dialed := 0
			target := func(string) string { dialed++; return tcp.Listener.Addr().String() }
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err = checkPublicListener(ctx, "example.com", []string{revision}, scenario.addresses, target, roots)
			if scenario.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if dialed != 2 {
					t.Fatalf("dialed %d addresses, want both families", dialed)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), scenario.wantErr) {
				t.Fatalf("err = %v, want it to mention %q", err, scenario.wantErr)
			}
			if scenario.wantErr == "not public" && dialed != 0 {
				t.Fatal("dialed a non-public address")
			}
		})
	}
}
