package endpoints

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestStagingWithdrawalScope(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	observe, err := StagingWithdrawalObserver(base64.StdEncoding.EncodeToString(publicKey), t.TempDir()+"/missing")
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []connect.ConnectEndpointSpec{{CustomerProject: "another", Hostname: stagingHost}, {CustomerProject: stagingProject, Hostname: "another." + StagingWithdrawalZone}} {
		got, err := observe(context.Background(), &connect.ConnectEndpoint{Spec: spec})
		if got.Absent || err == nil || err.Error() != "outside staging withdrawal scope" {
			t.Fatalf("scope accepted or read receipt: %+v %v", got, err)
		}
	}
}

func TestStagingReceipt(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	clock := func() time.Time { return now }
	valid := withdrawalReceipt{Contract: "connect/staging-withdrawal/v1", Project: stagingProject, Hostname: stagingHost, Zone: StagingWithdrawalZone, Epoch: "not-republished-42", AllAuthoritiesAbsent: true, Serial: 42, MaxHistoricalTTL: 3600, ObservedAt: now}
	for _, tc := range []struct {
		name   string
		change func(*withdrawalReceipt)
	}{
		{"valid", nil}, {"partial", nil}, {"timeout", nil}, {"tampered", nil}, {"wrong zone", func(r *withdrawalReceipt) { r.Zone = "datum-staging.net" }}, {"unknown history", func(r *withdrawalReceipt) { r.MaxHistoricalTTL = 0 }}, {"unknown continuity", func(r *withdrawalReceipt) { r.Epoch = "" }}, {"not converged", func(r *withdrawalReceipt) { r.AllAuthoritiesAbsent = false }}, {"stale", func(r *withdrawalReceipt) { r.ObservedAt = now.Add(-11 * time.Second) }}} {
		t.Run(tc.name, func(t *testing.T) {
			receipt := valid
			if tc.change != nil {
				tc.change(&receipt)
			}
			payload, _ := json.Marshal(receipt)
			signature := ed25519.Sign(key, payload)
			if tc.name == "tampered" {
				signature[0] ^= 1
			}
			data, _ := json.Marshal(signedReceipt{payload, signature})
			seen := map[string]bool{}
			got, err := verifyStagingReceipt(context.Background(), data, pub, func(_ context.Context, server string, serial uint32) error {
				seen[server] = true
				if serial != 42 {
					t.Fatal(serial)
				}
				if tc.name == "partial" && len(seen) == 3 {
					return errors.New("still published")
				}
				if tc.name == "timeout" {
					return context.DeadlineExceeded
				}
				return nil
			}, clock)
			if tc.name == "valid" {
				if err != nil || !got.Absent || got.Hostname != stagingHost || got.AbsenceEpoch != valid.Epoch || got.MaxServedTTL != time.Hour || !got.ObservedAt.Equal(now) || len(seen) != 4 {
					t.Fatalf("%+v %v %v", got, seen, err)
				}
			} else if err == nil || got.Absent {
				t.Fatal("accepted", got)
			}
		})
	}
}

func TestStagingDNSProof(t *testing.T) {
	host := dnsmessage.MustNewName(stagingHost + ".")
	zone := dnsmessage.MustNewName(StagingWithdrawalZone + ".")
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 17}, Questions: []dnsmessage.Question{{Name: host, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	for name, mutate := range map[string]func(*dnsmessage.Message){"valid": nil, "recursive": func(r *dnsmessage.Message) { r.Authoritative = false }, "NODATA": func(r *dnsmessage.Message) { r.RCode = dnsmessage.RCodeSuccess }, "wrong zone": func(r *dnsmessage.Message) { r.Authorities[0].Header.Name = host }, "missing SOA": func(r *dnsmessage.Message) { r.Authorities = nil }, "another serial": func(r *dnsmessage.Message) { r.Authorities[0].Body.(*dnsmessage.SOAResource).Serial++ }, "alias": func(r *dnsmessage.Message) {
		r.Answers = []dnsmessage.Resource{{Body: &dnsmessage.CNAMEResource{CNAME: zone}}}
	}, "truncated": func(r *dnsmessage.Message) { r.Truncated = true }, "mismatched question": func(r *dnsmessage.Message) { r.Questions = nil }} {
		t.Run(name, func(t *testing.T) {
			reply := query
			reply.Response = true
			reply.Authoritative = true
			reply.RCode = dnsmessage.RCodeNameError
			reply.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: zone, Class: dnsmessage.ClassINET}, Body: &dnsmessage.SOAResource{Serial: 42}}}
			if mutate != nil {
				mutate(&reply)
			}
			if err := checkAuthorityReply(query, reply, 42); (err == nil) != (name == "valid") {
				t.Fatal(err)
			}
		})
	}
}
