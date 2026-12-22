package workloadidentity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

	galacticwi "go.datum.net/galactic/pkg/workloadidentity"
)

// MaxConfigurationLength is the longest configuration a NetworkWorkloadIdentity
// carries, in characters: its configuration field's limit, so the hub's API
// server never refuses what Render returns.
const MaxConfigurationLength = 524288

// MaxConfigurationBytes is the most bytes a configuration Render returns may
// take. A cell's gateway loads at most 1 MiB, with the network the cell adds,
// for which this leaves 1 KiB. ASCII text reaches MaxConfigurationLength
// first.
const MaxConfigurationBytes = 1<<20 - 1<<10

// ErrTooLarge is a configuration over MaxConfigurationLength characters or
// MaxConfigurationBytes bytes.
var ErrTooLarge = errors.New("the configuration is too large")

// sizeLimits are the limits Render checks: MaxConfigurationLength and
// MaxConfigurationBytes, lowered only by tests.
var sizeLimits = struct{ characters, bytes int }{MaxConfigurationLength, MaxConfigurationBytes}

// AdditionShare is the percentage of the size limits issuers a network's
// settings don't list yet may fill (Fit). The rest is left for the issuers
// they list to grow into, as a key set grows while its keys rotate, so a
// routine rotation never pushes a listed issuer out.
const AdditionShare = 80

// withinShare reports whether data is within percent of both size limits.
func withinShare(data []byte, percent int) bool {
	return utf8.RuneCount(data) <= sizeLimits.characters*percent/100 && len(data) <= sizeLimits.bytes*percent/100
}

// Network is one network at one Location, as the renderer delivers it.
type Network struct {
	// Namespace is the network's namespace in its project.
	Namespace string
	// Name is the network's name.
	Name string
	// Location is where its gateways run: their endpoints' metro.
	Location string
	// ProjectUID is the project's UID, the path of every audience.
	ProjectUID string
	// Hosts are the hostnames of every endpoint that serves the network at
	// the Location. A token's audience names one of them.
	Hosts []string
	// Prefix is the network's IPv6 prefix, which each issuer's rule grants.
	Prefix string
}

// configuration is the JSON a cell's gateway loads, without network, which
// the cell adds. Its member order is fixed, so equal inputs give equal bytes.
type configuration struct {
	Audiences  []string          `json:"audiences"`
	Revision   int64             `json:"revision"`
	RenderedAt string            `json:"renderedAt"`
	Issuers    []json.RawMessage `json:"issuers"`
	Rules      []rule            `json:"rules"`
}

type rule struct {
	Name    string  `json:"name"`
	Subject subject `json:"subject"`
	Grant   grant   `json:"grant"`
}

type subject struct {
	Issuer string `json:"issuer"`
}

type grant struct {
	Routes []string `json:"routes"`
}

// Audience is the aud value a token must have to join the project's networks
// at host.
func Audience(host, projectUID string) string {
	return "https://" + host + "/projects/" + projectUID
}

// Render returns network's configuration with issuers at revision, stamped
// renderedAt: one audience per host, and for each issuer, as CompileRules
// returns them, its entry and one rule, named issuer.Rule, granting the
// network's prefix. It is checked exactly as a cell's gateway loads it, and
// against MaxConfigurationLength and MaxConfigurationBytes (ErrTooLarge). With
// no issuers it admits no one, which ends the network's sessions.
func Render(network Network, issuers []Issuer, revision int64, renderedAt time.Time) ([]byte, error) {
	audiences := make([]string, 0, len(network.Hosts))
	seen := map[string]bool{}
	for _, host := range network.Hosts {
		audience := Audience(host, network.ProjectUID)
		if !seen[audience] {
			seen[audience] = true
			audiences = append(audiences, audience)
		}
	}
	sort.Strings(audiences)
	issuers = append([]Issuer(nil), issuers...)
	sort.Slice(issuers, func(i, j int) bool { return issuers[i].Name < issuers[j].Name })
	c := configuration{Audiences: audiences, Revision: revision,
		RenderedAt: renderedAt.UTC().Format(time.RFC3339), Issuers: []json.RawMessage{}, Rules: []rule{}}
	for _, issuer := range issuers {
		c.Issuers = append(c.Issuers, issuer.Entry)
		c.Rules = append(c.Rules, rule{Name: issuer.Rule, Subject: subject{Issuer: issuer.URL},
			Grant: grant{Routes: []string{network.Prefix}}})
	}
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if err := checkSize(data, sizeLimits.characters, sizeLimits.bytes); err != nil {
		return nil, err
	}
	if _, err := galacticwi.CheckConfiguration(data); err != nil {
		return nil, fmt.Errorf("the configuration for network %s/%s at %s: %w", network.Namespace, network.Name,
			network.Location, err)
	}
	return data, nil
}

func checkSize(data []byte, maxCharacters, maxBytes int) error {
	if n := utf8.RuneCount(data); n > maxCharacters {
		return fmt.Errorf("%w: %d characters, over the limit of %d", ErrTooLarge, n, maxCharacters)
	}
	if len(data) > maxBytes {
		return fmt.Errorf("%w: %d bytes, over the limit of %d", ErrTooLarge, len(data), maxBytes)
	}
	return nil
}

// Fit returns the issuers one configuration for network holds, and those
// left out because it can't hold them as well. A configuration over Render's
// size limits would be refused whole, withdrawals included, so an issuer that
// doesn't fit is left out rather than holding back the rest. Issuers
// delivered reports true for, those the network's settings already list,
// come first, so an addition never displaces one a network admits; then the
// others, the one whose rule is older first. Each is kept only
// if the configuration still fits at the largest revision, so a later
// revision never takes it over a limit; an issuer not yet listed, only while
// it stays within AdditionShare of the limits.
func Fit(network Network, issuers []Issuer, delivered func(Issuer) bool) ([]Issuer, []Issuer, error) {
	stamp := time.Unix(0, 0)
	listedOnly := !slices.ContainsFunc(issuers, func(issuer Issuer) bool { return !delivered(issuer) })
	switch data, err := Render(network, issuers, math.MaxInt64, stamp); {
	case err == nil && (listedOnly || withinShare(data, AdditionShare)):
		return issuers, nil, nil
	case err != nil && !errors.Is(err, ErrTooLarge):
		return nil, nil, err
	}
	ordered := slices.Clone(issuers)
	sort.SliceStable(ordered, func(i, j int) bool {
		if a, b := delivered(ordered[i]), delivered(ordered[j]); a != b {
			return a
		}
		return ordered[i].before(ordered[j])
	})
	var kept, left []Issuer
	for _, issuer := range ordered {
		data, err := Render(network, append(slices.Clone(kept), issuer), math.MaxInt64, stamp)
		switch {
		case errors.Is(err, ErrTooLarge), err == nil && !delivered(issuer) && !withinShare(data, AdditionShare):
			left = append(left, issuer)
		case err != nil:
			return nil, nil, err
		default:
			kept = append(kept, issuer)
		}
	}
	return kept, left, nil
}

// ObjectName is the name of a network's NetworkWorkloadIdentity on the hub:
// short, stable, and distinct for each project, namespace in it, network and
// Location. Every project's objects share the hub's runtime namespace, and two
// projects may each have a network of one name, so the project is part of it.
func ObjectName(project, namespace, network, location string) string {
	sum := sha256.Sum256([]byte(project + "\x00" + namespace + "\x00" + network + "\x00" + location))
	return "wi-" + hex.EncodeToString(sum[:16])
}

// SameContent reports whether two configurations Render returned differ at
// most in their revision and renderedAt, so a writer raises the revision only
// when something a cell uses changed.
func SameContent(a, b []byte) (bool, error) {
	strip := func(data []byte) ([]byte, error) {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(data, &members); err != nil {
			return nil, err
		}
		delete(members, "revision")
		delete(members, "renderedAt")
		return json.Marshal(members)
	}
	left, err := strip(a)
	if err != nil {
		return false, err
	}
	right, err := strip(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(left, right), nil
}
