package helper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func frame(body string) []byte {
	b := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(b, uint32(len(body)))
	return append(b, body...)
}

func TestFrameRoundTrip(t *testing.T) {
	nw := &Network{
		Prefix:  netip.MustParsePrefix("fd20:db8:4c::6:0:0/96"),
		Address: netip.MustParseAddr("fd20:db8:4c::6:0:1"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("fd20:db8:4c::/48"), netip.MustParsePrefix("fd53::53/128")},
		MTU:     1280,
	}
	messages := []any{
		&Request{Version: Version, Op: OpInspect},
		&Request{Version: Version, Op: OpOpen, Interface: "dc0123456789"},
		&Request{Version: Version, Op: OpOpen, Interface: "dc0123456789", Approval: func() *Approval { a := testApproval(); return &a }()},
		&Request{Version: Version, Op: OpApply, Network: nw},
		&Request{Version: Version, Op: OpApply, Network: &Network{Address: nw.Address}},
		&Response{Version: Version, Session: &SessionInfo{Interface: "dc0123456789", MTU: 1400}},
		&Response{Version: Version, Error: &Error{Code: CodeRefused, Message: "no"}},
		&Response{Version: Version, Status: &Status{
			AllowedUID: 1000,
			Networks:   []Approval{testApproval()},
			Policy:     func() *Policy { p := RustDefaultPolicy([]string{"internal.example"}); return &p }(),
			Active:     []ActiveSession{{Interface: "dc0123456789", Network: nw}, {Interface: "dcb", Policy: true}},
		}},
	}
	for _, want := range messages {
		var buf bytes.Buffer
		if err := writeFrame(&buf, want); err != nil {
			t.Fatalf("write %+v: %v", want, err)
		}
		got := reflect.New(reflect.TypeOf(want).Elem()).Interface()
		if err := readFrame(&buf, got); err != nil {
			t.Fatalf("read %+v: %v", want, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("round trip:\n got %+v\nwant %+v", got, want)
		}
		if buf.Len() != 0 {
			t.Errorf("%d bytes left after one frame", buf.Len())
		}
	}
}

func TestWireFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, Request{Version: Version, Op: OpOpen, Interface: "dca"}); err != nil {
		t.Fatal(err)
	}
	want := frame(`{"version":4,"op":"open","interface":"dca"}`)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("frame = %q, want %q", buf.Bytes(), want)
	}

	// An open with the network for a policy to grant. A version 3 helper
	// decodes strictly and would refuse the member, so the version moved.
	buf.Reset()
	a := Approval{Interface: "dca", AddressPrefixes: prefixes("fd00::/96"), MTU: 1280}
	if err := writeFrame(&buf, Request{Version: Version, Op: OpOpen, Interface: "dca", Approval: &a}); err != nil {
		t.Fatal(err)
	}
	want = frame(`{"version":4,"op":"open","interface":"dca","approval":{"interface_name":"dca","address_prefixes":["fd00::/96"],"routes":null,"mtu":1280}}`)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("frame = %q, want %q", buf.Bytes(), want)
	}
}

// A daemon of protocol 3 is refused with a version error, which the setup
// plan turns into an upgrade, and the version 3 frame of an open still
// decodes, so the refusal is a clean one.
func TestOlderProtocolIsRefused(t *testing.T) {
	var req Request
	if err := readFrame(bytes.NewReader(frame(`{"version":3,"op":"open","interface":"dca"}`)), &req); err != nil {
		t.Fatal(err)
	}
	if err := req.check(); err == nil || err.Code != CodeVersion {
		t.Fatalf("check = %v, want a version error", err)
	}
	var resp Response
	if err := readFrame(bytes.NewReader(frame(`{"version":3,"status":{"allowed_uid":1000,"networks":[],"active":[]}}`)), &resp); err != nil {
		t.Fatal(err)
	}
	if err := resp.err(); !errors.Is(err, ErrVersion) {
		t.Fatalf("response err = %v, want ErrVersion", err)
	}
}

func TestReadFrameRefuses(t *testing.T) {
	huge := make([]byte, 4)
	binary.BigEndian.PutUint32(huge, MaxFrame+1)
	tests := []struct {
		name      string
		in        []byte
		malformed bool
	}{
		{"empty input", nil, false},
		{"short header", []byte{0, 0}, false},
		{"zero length", frame(""), true},
		{"oversized length", huge, true},
		{"length of 4 GiB", []byte{0xff, 0xff, 0xff, 0xff}, true},
		{"truncated body", frame(`{"version":3}`)[:8], false},
		{"not JSON", frame("hello"), true},
		{"unknown field", frame(`{"version":3,"op":"inspect","approve":true}`), true},
		{"approval smuggled in", frame(`{"version":3,"op":"open","interface":"dca","networks":[]}`), true},
		{"wrong type", frame(`{"version":"1"}`), true},
		{"trailing value", frame(`{"version":3,"op":"inspect"}{"op":"open"}`), true},
		{"bad address", frame(`{"version":3,"op":"apply","network":{"address":"fd00::1/64"}}`), true},
		{"bad route", frame(`{"version":3,"op":"apply","network":{"address":"fd00::1","routes":["default"]}}`), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var req Request
			err := readFrame(bytes.NewReader(tt.in), &req)
			if err == nil {
				t.Fatalf("accepted %q as %+v", tt.in, req)
			}
			var m *malformedError
			if got := errors.As(err, &m); got != tt.malformed {
				t.Errorf("malformed = %v, want %v (%v)", got, tt.malformed, err)
			}
		})
	}
}

func TestEncodeFrameRefusesOversized(t *testing.T) {
	_, err := encodeFrame(Response{Error: &Error{Message: strings.Repeat("x", MaxFrame)}})
	if err == nil {
		t.Fatal("encoded a frame over the limit")
	}
	if err := writeFrame(io.Discard, Response{Error: &Error{Message: strings.Repeat("x", MaxFrame)}}); err == nil {
		t.Fatal("wrote a frame over the limit")
	}
}

func TestRequestCheck(t *testing.T) {
	nw := &Network{Address: netip.MustParseAddr("fd00::1")}
	site := &SiteRequest{Local: prefixes("192.168.1.0/24")}
	tests := []struct {
		req  Request
		code string
	}{
		{Request{Version: Version, Op: OpInspect}, ""},
		{Request{Version: Version, Op: OpClear}, ""},
		{Request{Version: Version, Op: OpOpen, Interface: "dca"}, ""},
		{Request{Version: Version, Op: OpApply, Network: nw}, ""},
		{Request{Version: 0, Op: OpInspect}, CodeVersion},
		{Request{Version: 1, Op: OpInspect}, CodeVersion},
		{Request{Version: Version}, CodeInvalid},
		{Request{Version: Version, Op: "approve"}, CodeInvalid},
		{Request{Version: Version, Op: "shell"}, CodeInvalid},
		{Request{Version: Version, Op: OpInspect, Interface: "dca"}, CodeInvalid},
		{Request{Version: Version, Op: OpInspect, Network: nw}, CodeInvalid},
		{Request{Version: Version, Op: OpClear, Network: nw}, CodeInvalid},
		{Request{Version: Version, Op: OpOpen}, CodeInvalid},
		{Request{Version: Version, Op: OpOpen, Interface: "dca", Network: nw}, CodeInvalid},
		{Request{Version: Version, Op: OpApply}, CodeInvalid},
		{Request{Version: Version, Op: OpApply, Interface: "dca", Network: nw}, CodeInvalid},
		{Request{Version: Version, Op: OpOpenSite, Site: site}, ""},
		{Request{Version: 2, Op: OpOpenSite, Site: site}, CodeVersion},
		{Request{Version: Version, Op: OpOpenSite}, CodeInvalid},
		{Request{Version: Version, Op: OpOpenSite, Site: site, Interface: "ds0"}, CodeInvalid},
		{Request{Version: Version, Op: OpOpenSite, Site: site, Network: nw}, CodeInvalid},
		{Request{Version: Version, Op: OpApply, Network: nw, Site: site}, CodeInvalid},
		{Request{Version: Version, Op: OpOpen, Interface: "dca", Site: site}, CodeInvalid},
		{Request{Version: Version, Op: OpInspect, Site: site}, CodeInvalid},
		{Request{Version: Version, Op: OpClear, Site: site}, CodeInvalid},
		{Request{Version: Version, Op: OpOpen, Interface: "dca", Approval: &Approval{Interface: "dca"}}, ""},
		{Request{Version: Version, Op: OpOpen, Interface: "dca", Approval: &Approval{Interface: "dcb"}}, CodeInvalid},
		{Request{Version: Version, Op: OpInspect, Approval: &Approval{Interface: "dca"}}, CodeInvalid},
		{Request{Version: Version, Op: OpClear, Approval: &Approval{Interface: "dca"}}, CodeInvalid},
		{Request{Version: Version, Op: OpApply, Network: nw, Approval: &Approval{Interface: "dca"}}, CodeInvalid},
		{Request{Version: Version, Op: OpOpenSite, Site: site, Approval: &Approval{Interface: "dca"}}, CodeInvalid},
		{Request{Version: 3, Op: OpOpen, Interface: "dca"}, CodeVersion},
	}
	for _, tt := range tests {
		got := ""
		if err := tt.req.check(); err != nil {
			got = err.Code
		}
		if got != tt.code {
			t.Errorf("check(%+v) = %q, want %q", tt.req, got, tt.code)
		}
	}
}

func TestErrorIs(t *testing.T) {
	err := fmt.Errorf("open: %w", error(errorf(CodeRefused, "route outside")))
	if !errors.Is(err, ErrRefused) {
		t.Error("a refused error is not ErrRefused")
	}
	if errors.Is(err, ErrBusy) {
		t.Error("a refused error is ErrBusy")
	}
	if errors.Is(ErrRefused, errorf(CodeRefused, "something else")) {
		t.Error("a sentinel matches an error with a message")
	}
}
