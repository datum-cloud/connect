package endpoints

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"golang.org/x/net/dns/dnsmessage"
)

const StagingWithdrawalZone = "connect.datum-staging.net"
const stagingHost = "cp-53a4ae5dfe89c5aea13e6b07088da2306597c4c6." + StagingWithdrawalZone
const stagingProject = "connect-managed-e2e-staging"

var stagingAuthorities = []string{"67.14.174.66:53", "[2607:ed40:64::2]:53", "67.14.174.65:53", "[2607:ed40:64::1]:53"}

type withdrawalReceipt struct {
	Contract, Project, Hostname, Zone, Epoch string
	AllAuthoritiesAbsent                     bool
	Serial, MaxHistoricalTTL                 uint32
	ObservedAt                               time.Time
}

type signedReceipt struct{ Payload, Signature []byte }

func StagingWithdrawalObserver(key, path string) (func(context.Context, *connect.ConnectEndpoint) (WithdrawalObservation, error), error) {
	pub, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(pub) != ed25519.PublicKeySize || path == "" {
		return nil, fmt.Errorf("staging withdrawal requires a pinned Ed25519 provider key and receipt file")
	}
	return func(ctx context.Context, endpoint *connect.ConnectEndpoint) (WithdrawalObservation, error) {
		if endpoint.Spec.CustomerProject != stagingProject || endpoint.Spec.Hostname != stagingHost {
			return WithdrawalObservation{}, fmt.Errorf("outside staging withdrawal scope")
		}
		file, err := os.Open(path)
		if err != nil {
			return WithdrawalObservation{}, err
		}
		defer file.Close()
		const limit = 16 << 10
		data, err := io.ReadAll(io.LimitReader(file, limit+1))
		if err != nil || len(data) > limit {
			return WithdrawalObservation{}, fmt.Errorf("unreadable or oversized staging withdrawal receipt")
		}
		return verifyStagingReceipt(ctx, data, pub, authorityNXDOMAIN, time.Now)
	}, nil
}

func verifyStagingReceipt(ctx context.Context, data []byte, pub ed25519.PublicKey, probe func(context.Context, string, uint32) error, now func() time.Time) (WithdrawalObservation, error) {
	var envelope signedReceipt
	var receipt withdrawalReceipt
	if json.Unmarshal(data, &envelope) != nil || !ed25519.Verify(pub, envelope.Payload, envelope.Signature) || json.Unmarshal(envelope.Payload, &receipt) != nil {
		return WithdrawalObservation{}, fmt.Errorf("invalid provider receipt")
	}
	fresh := func() bool { age := now().Sub(receipt.ObservedAt); return age >= 0 && age <= 10*time.Second }
	if receipt.Contract != "connect/staging-withdrawal/v1" || receipt.Project != stagingProject || receipt.Zone != StagingWithdrawalZone || receipt.Hostname != stagingHost || !receipt.AllAuthoritiesAbsent || receipt.Epoch == "" || receipt.MaxHistoricalTTL == 0 || receipt.Serial == 0 || !fresh() {
		return WithdrawalObservation{}, fmt.Errorf("incomplete, stale or mismatched authority evidence")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, server := range stagingAuthorities {
		if err := probe(ctx, server, receipt.Serial); err != nil {
			return WithdrawalObservation{}, fmt.Errorf("authority %s: %w", server, err)
		}
	}
	if ctx.Err() != nil || !fresh() {
		return WithdrawalObservation{}, fmt.Errorf("observation expired during verification")
	}
	return WithdrawalObservation{Hostname: receipt.Hostname, Absent: true, AbsenceEpoch: receipt.Epoch, MaxServedTTL: time.Duration(receipt.MaxHistoricalTTL) * time.Second, ObservedAt: receipt.ObservedAt}, nil
}

func authorityNXDOMAIN(ctx context.Context, server string, serial uint32) error {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	name, err := dnsmessage.NewName(stagingHost + ".")
	if err != nil {
		return err
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:])}, Questions: []dnsmessage.Question{question}}
	body, err := query.Pack()
	if err != nil {
		return err
	}
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", server)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)); err != nil {
		return err
	}
	var length uint16
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		return err
	}
	body = make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(body); err != nil {
		return err
	}
	return checkAuthorityReply(query, reply, serial)
}

func checkAuthorityReply(query, reply dnsmessage.Message, serial uint32) error {
	question := query.Questions[0]
	if !reply.Response || reply.ID != query.ID || reply.OpCode != 0 || reply.Truncated || !reply.Authoritative || reply.RCode != dnsmessage.RCodeNameError || len(reply.Questions) != 1 || reply.Questions[0] != question || len(reply.Answers) != 0 || len(reply.Authorities) != 1 || len(reply.Additionals) != 0 {
		return fmt.Errorf("not an unambiguous authoritative NXDOMAIN")
	}
	record := reply.Authorities[0]
	soa, ok := record.Body.(*dnsmessage.SOAResource)
	if !ok || record.Header.Class != dnsmessage.ClassINET || record.Header.Name.String() != StagingWithdrawalZone+"." || soa.Serial != serial {
		return fmt.Errorf("SOA does not match attested zone revision")
	}
	return nil
}
