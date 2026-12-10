// Package helper splits the daemon's privileges. A small root process, the
// network helper, owns everything that needs CAP_NET_ADMIN: it creates the
// TUN interface, assigns its address and installs its routes. The daemon
// runs as an ordinary user, keeps the Connector key and talks to the gateway.
//
// The two talk over a unix socket. The helper serves one local user, whom it
// identifies by the socket's peer credentials, and only inside what a
// root-owned approval file allows: a named interface, the prefixes an
// address may come from, the prefixes a route may fall in, and an MTU limit,
// or a standing policy that bounds the same things for any network that
// fits it. Nothing the daemon sends can widen an approval or the policy,
// and no request writes either.
//
// A session is one connection. The daemon opens an approved network, and the
// helper creates the TUN interface and passes its file descriptor back with
// SCM_RIGHTS. The daemon then asks the helper to apply and clear the network
// the gateway assigns, and may ask it to open the approved site router
// interface beside it. When the connection ends for any reason, the helper
// clears the network and deletes both interfaces.
//
// The daemon can write any packet into an interface whose descriptor it
// holds. The helper therefore has the kernel filter what arrives on each
// one with an nftables table of its own, installed before the descriptor
// is passed and removed only after the interface is gone; see filter.go.
package helper

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"go.datum.net/connect-go"
)

// Version is the wire protocol version. Both sides refuse any other.
//
// Version 2 added Response.Warning and the DNS member of the approvals an
// inspect returns. Version 3 added OpOpenSite with Request.Site and
// Response.Site, the Site member of approvals and ActiveSession.Site.
// Version 4 added Request.Approval to OpOpen, the network a policy may
// grant, with Status.Policy and ActiveSession.Policy. Messages are decoded
// strictly, so an older peer could not read them.
const Version = 4

// MaxFrame is the largest message body either side accepts, in bytes.
const MaxFrame = 256 << 10

// Op names a request.
type Op string

const (
	// OpInspect lists the approvals and the open sessions.
	OpInspect Op = "inspect"
	// OpOpen creates the TUN interface of an approved network and starts a
	// session on the connection.
	OpOpen Op = "open"
	// OpApply configures the session's interface with a network.
	OpApply Op = "apply"
	// OpClear removes the network the session last applied.
	OpClear Op = "clear"
	// OpOpenSite creates the session's site router interface, inside the
	// approval's Site, and passes its descriptor.
	OpOpenSite Op = "open_site"
)

// Request is a message from the daemon. Interface is set for OpOpen only,
// Network for OpApply only and Site for OpOpenSite only.
//
// Approval may accompany OpOpen: the narrowest approval of the network the
// daemon means to attach, for the administrator's policy to grant when no
// exact approval covers it. It names the same interface. It never widens
// an exact approval, and the policy grants no more of it than it covers.
type Request struct {
	Version   int          `json:"version"`
	Op        Op           `json:"op"`
	Interface string       `json:"interface,omitempty"`
	Approval  *Approval    `json:"approval,omitempty"`
	Network   *Network     `json:"network,omitempty"`
	Site      *SiteRequest `json:"site,omitempty"`
}

// SiteRequest is the site router interface a session asks for: the
// networks on each side. Each must lie inside the approval's.
type SiteRequest struct {
	Local  []netip.Prefix `json:"local_networks"`
	Remote []netip.Prefix `json:"remote_networks"`
}

// Response answers one Request. Error is set when the request failed.
// Status answers OpInspect, Session answers OpOpen and Site answers
// OpOpenSite. The message that carries Session or Site also carries the TUN
// file descriptor as SCM_RIGHTS ancillary data.
//
// Warning can accompany a successful OpApply: the network is applied, and
// something optional beside it, the approved private DNS, is not. The text
// is for the user and says what to do.
type Response struct {
	Version int          `json:"version"`
	Error   *Error       `json:"error,omitempty"`
	Warning string       `json:"warning,omitempty"`
	Status  *Status      `json:"status,omitempty"`
	Session *SessionInfo `json:"session,omitempty"`
	Site    *SessionInfo `json:"site,omitempty"`
}

// SessionInfo describes the interface a session opened.
type SessionInfo struct {
	Interface string `json:"interface"`
	MTU       int    `json:"mtu"`
}

// Status is what the helper holds: the approvals and policy on disk and
// the sessions that are open.
type Status struct {
	AllowedUID uint32          `json:"allowed_uid"`
	Networks   []Approval      `json:"networks"`
	Policy     *Policy         `json:"policy,omitempty"`
	Active     []ActiveSession `json:"active"`
}

// ActiveSession is one open session. Network is nil until one is applied,
// Site is empty unless the session opened its site interface, and Policy is
// set when the administrator's policy granted the session rather than an
// exact approval.
type ActiveSession struct {
	Interface string   `json:"interface"`
	Network   *Network `json:"network,omitempty"`
	Site      string   `json:"site,omitempty"`
	Policy    bool     `json:"policy,omitempty"`
}

// Network is connect.Network on the wire.
type Network struct {
	Prefix  netip.Prefix   `json:"prefix,omitzero"`
	Address netip.Addr     `json:"address"`
	Routes  []netip.Prefix `json:"routes,omitempty"`
	MTU     int            `json:"mtu,omitempty"`
}

func wireNetwork(nw connect.Network) *Network {
	return &Network{Prefix: nw.Prefix, Address: nw.Address, Routes: nw.Routes, MTU: nw.MTU}
}

func (n Network) network() connect.Network {
	return connect.Network{Prefix: n.Prefix, Address: n.Address, Routes: n.Routes, MTU: n.MTU}
}

// Error codes a Response carries.
const (
	// CodeInvalid means the request was malformed or out of order.
	CodeInvalid = "invalid_request"
	// CodeVersion means the two sides speak different protocol versions.
	CodeVersion = "version_mismatch"
	// CodeNotApproved means no approval names the requested interface and
	// the policy does not grant it, or the approval changed while the
	// session was open.
	CodeNotApproved = "not_approved"
	// CodeRefused means the network is outside what the approval allows.
	CodeRefused = "refused"
	// CodeBusy means another session holds the interface or an overlapping
	// route, or the policy's limit of networks at once is reached.
	CodeBusy = "busy"
	// CodeFailed means the kernel refused the change.
	CodeFailed = "failed"
)

// Error is a failure the helper reports. Compare it to the Err values with
// errors.Is.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return "network helper: " + e.Message }

// Is reports whether target is one of the Err values with the same code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Message == "" && t.Code == e.Code
}

// The helper's failures, for errors.Is.
var (
	ErrInvalid     error = &Error{Code: CodeInvalid}
	ErrVersion     error = &Error{Code: CodeVersion}
	ErrNotApproved error = &Error{Code: CodeNotApproved}
	ErrRefused     error = &Error{Code: CodeRefused}
	ErrBusy        error = &Error{Code: CodeBusy}
	ErrFailed      error = &Error{Code: CodeFailed}
)

func errorf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// check refuses a request whose fields do not fit its operation, so that no
// request can be read two ways.
func (r Request) check() *Error {
	if r.Version != Version {
		return errorf(CodeVersion, "protocol version %d is not supported; this helper speaks version %d", r.Version, Version)
	}
	switch r.Op {
	case OpInspect, OpClear:
		if r.Interface != "" || r.Approval != nil || r.Network != nil || r.Site != nil {
			return errorf(CodeInvalid, "%s takes no arguments", r.Op)
		}
	case OpOpen:
		if r.Interface == "" || r.Network != nil || r.Site != nil {
			return errorf(CodeInvalid, "open takes an interface, optionally the network's approval, and nothing else")
		}
		if r.Approval != nil && r.Approval.Interface != r.Interface {
			return errorf(CodeInvalid, "open names one interface and asks for another")
		}
	case OpApply:
		if r.Interface != "" || r.Approval != nil || r.Network == nil || r.Site != nil {
			return errorf(CodeInvalid, "apply takes a network and nothing else")
		}
	case OpOpenSite:
		if r.Interface != "" || r.Approval != nil || r.Network != nil || r.Site == nil {
			return errorf(CodeInvalid, "open_site takes the site's networks and nothing else")
		}
	default:
		return errorf(CodeInvalid, "unknown operation")
	}
	return nil
}

// encodeFrame renders v as one frame: a 4-byte big-endian body length, then
// the body as JSON.
func encodeFrame(v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("helper: encode message: %w", err)
	}
	if len(body) > MaxFrame {
		return nil, fmt.Errorf("helper: message of %d bytes exceeds the %d byte limit", len(body), MaxFrame)
	}
	frame := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	return append(frame, body...), nil
}

// writeFrame writes v as one frame in a single Write.
func writeFrame(w io.Writer, v any) error {
	frame, err := encodeFrame(v)
	if err != nil {
		return err
	}
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("helper: write message: %w", err)
	}
	return nil
}

// readFrame reads one frame into v. It refuses an oversized or empty frame,
// a field v does not have, and anything after the JSON value.
func readFrame(r io.Reader, v any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return fmt.Errorf("helper: read message: %w", err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > MaxFrame {
		return &malformedError{fmt.Errorf("helper: message of %d bytes is outside the 1 to %d byte limit", size, MaxFrame)}
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return fmt.Errorf("helper: read message: %w", err)
	}
	return decodeStrict(body, v)
}

// decodeStrict decodes exactly one JSON value with no unknown fields.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return &malformedError{fmt.Errorf("helper: decode message: %w", err)}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return &malformedError{errors.New("helper: decode message: data after the JSON value")}
	}
	return nil
}

// malformedError marks a message that arrived whole and could not be
// understood, as opposed to a connection that failed.
type malformedError struct{ err error }

func (e *malformedError) Error() string { return e.err.Error() }
func (e *malformedError) Unwrap() error { return e.err }
