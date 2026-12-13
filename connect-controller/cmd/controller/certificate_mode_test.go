package main

import (
	"context"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

func TestEndpointCertificateModeSelection(t *testing.T) {
	const modeError = "select exactly one of endpoint-ordinary-dns01 and certificate-writer-uid"
	const remainingFlagsError = "managed endpoints require explicit project, certificate, Karmada and configuration flags"
	for _, test := range []struct {
		name     string
		ordinary bool
		uid      string
		want     string
	}{
		{"neither", false, "", modeError},
		{"both", true, "writer-uid", modeError},
		{"ordinary", true, "", remainingFlagsError},
		{"writer-bound", false, "writer-uid", remainingFlagsError},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := endpointFlags{Enabled: true, OrdinaryDNS01: test.ordinary, CertificateWriterUID: test.uid}
			options.observeWithdrawal = func(context.Context, *connect.ConnectEndpoint) (endpoints.WithdrawalObservation, error) {
				panic("startup validation must not call the observer")
			}
			_, err := options.setup(nil, nil, nil, nil)
			if err == nil || err.Error() != test.want {
				t.Fatalf("setup error = %v, want %q", err, test.want)
			}
		})
	}
}
