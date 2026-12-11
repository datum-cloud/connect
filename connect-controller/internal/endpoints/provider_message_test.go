package endpoints

import (
	"errors"
	"strings"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// reportMessage sets the provider message on the fixture's single instance.
func (f *agentFixture) reportMessage(message string) {
	f.t.Helper()
	endpoint := f.endpoint()
	instances, _, _ := unstructured.NestedSlice(endpoint.Object, "status", "instances")
	instances[0].(map[string]any)["message"] = message
	if err := unstructured.SetNestedSlice(endpoint.Object, instances, "status", "instances"); err != nil {
		f.t.Fatal(err)
	}
	if err := f.cell.Update(f.t.Context(), endpoint); err != nil {
		f.t.Fatal(err)
	}
}

func TestCellAgentReportsProviderErrorWithMessage(t *testing.T) {
	f := newAgentFixture(t, false)
	digest := f.deliver(1, "endpoint.connect.example.test")
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonProviderPending)

	f.acknowledge(1, "", "Error", f.now)
	f.reportMessage("certificate rejected: key mismatch")
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	status := f.expectPhase("CapacityVerified", ReasonProviderError)
	if message, _ := status["message"].(string); !strings.Contains(message, "certificate rejected: key mismatch") || !strings.Contains(message, "ei-pod-a") {
		t.Fatalf("status message = %q, want the provider's message", message)
	}

	// An instance still applying reports pending, with its message.
	f.acknowledge(0, "", "Applied", f.now)
	f.reportMessage("loading certificate")
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	status = f.expectPhase("CapacityVerified", ReasonProviderPending)
	if message, _ := status["message"].(string); !strings.Contains(message, "loading certificate") {
		t.Fatalf("status message = %q, want the provider's message", message)
	}

	// Serving clears the message.
	f.acknowledge(1, digest, "Applied", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	if status := f.expectPhase("Serving", ""); status["message"] != nil {
		t.Fatalf("serving status kept a message: %v", status)
	}
}

func TestCellAgentIgnoresErrorForEarlierRevision(t *testing.T) {
	f := newAgentFixture(t, false)
	f.deliver(1, "endpoint.connect.example.test")
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	// The instance failed revision 0 and has not observed revision 1 yet.
	f.acknowledge(0, "", "Error", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonProviderPending)
}

func TestTruncateMessageKeepsRunes(t *testing.T) {
	message := strings.Repeat("a", maxDemandMessage-1) + "é"
	got := truncateMessage(message)
	if len(got) != maxDemandMessage-1 || !strings.HasPrefix(message, got) {
		t.Fatalf("truncated to %d bytes", len(got))
	}
	if truncateMessage("short") != "short" {
		t.Fatal("short message changed")
	}
}

func TestNotServingMessageCarriesProviderMessage(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		state  *reflectedState
		want   string
	}{
		"provider error":  {"NotServing", &reflectedState{Reason: ReasonProviderError, Message: "provider instance ei-a reports an error: bad key"}, "the cell reports ProviderError: provider instance ei-a reports an error: bad key"},
		"no message":      {"NotServing", &reflectedState{Reason: ReasonProviderPending}, "the cell reports ProviderPending"},
		"no cell reason":  {"NotServing", &reflectedState{}, "NotServing"},
		"evidence absent": {"ServingEvidencePending", nil, "ServingEvidencePending"},
	} {
		if got := notServingMessage(tc.reason, tc.state); got != tc.want {
			t.Errorf("%s: message = %q, want %q", name, got, tc.want)
		}
	}
}

func TestAdvertisedTransportsFollowListenerPorts(t *testing.T) {
	for name, tc := range map[string]struct {
		listener connect.EndpointListenerReference
		want     []string
	}{
		"TCP and UDP": {connect.EndpointListenerReference{TCPBackendPort: 8443, UDPBackendPort: 8443}, []string{"h3", "h2"}},
		"no TCP port": {connect.EndpointListenerReference{UDPBackendPort: 8443}, []string{"h3"}},
		"no UDP port": {connect.EndpointListenerReference{TCPBackendPort: 8443}, []string{"h2"}},
	} {
		if got := AdvertisedTransports(tc.listener); strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: transports = %v, want %v", name, got, tc.want)
		}
	}
}

func TestProviderErrorWaitsForFreshHeartbeat(t *testing.T) {
	f := newAgentFixture(t, false)
	f.deliver(1, "endpoint.connect.example.test")
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.acknowledge(1, "", "Error", f.now.Add(-time.Minute))
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonProviderPending)
}

// A disable whose provider reports Error is not a provider failure: Error with
// forwardingStopped at the disabling revision is how the provider acknowledges
// it stopped serving an endpoint it rejects, and the endpoint is released.
func TestDisableAcknowledgedWithErrorIsNotProviderError(t *testing.T) {
	f := newAgentFixture(t, false)
	digest := f.deliver(1, "endpoint.connect.example.test")
	_ = f.round()
	f.acknowledge(1, digest, "Applied", f.now)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	if err := f.cell.Delete(t.Context(), f.request); err != nil {
		t.Fatal(err)
	}
	if err := f.cell.Delete(t.Context(), f.endpoint()); err != nil {
		t.Fatal(err)
	}
	if err := f.round(); err != nil {
		t.Fatal(err)
	}

	// Error at the disabling revision while still forwarding: pending.
	f.report(2, 0, "Error", false)
	f.reportMessage("fence rejected")
	err := f.round()
	var failed *ProviderError
	if err == nil || errors.As(err, &failed) || f.endpoint() == nil {
		t.Fatalf("disable round = %v, want pending without ProviderError", err)
	}
	if !strings.Contains(err.Error(), "fence rejected") {
		t.Fatalf("disable round = %v, want the provider's message", err)
	}

	// Error with forwarding stopped completes the disable.
	f.report(2, 0, "Error", true)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	if endpoint := f.endpoint(); endpoint != nil {
		t.Fatalf("deleting endpoint not released: %v", endpoint.GetFinalizers())
	}
}
