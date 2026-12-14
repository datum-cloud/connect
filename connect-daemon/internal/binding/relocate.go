package binding

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// relocateBudget bounds one Relocate: the reads, the probes and the patch.
const relocateBudget = 20 * time.Second

// Relocation is what Relocate found and did.
type Relocation struct {
	// Gateway is the gateway the binding names.
	Gateway string
	// Candidates is how many Ready Locations of the gateway were measured.
	Candidates int
	// Preferred is the binding's preferredLocation once Relocate returned.
	Preferred string
	// Moved is set when Relocate patched the preferredLocation to a
	// Location other than the one being served.
	Moved bool
	// Unreachable holds each measured Location this host could not reach,
	// with why. Served is one of them when the Location being served could
	// not be reached.
	Unreachable map[string]error
	// ServedUnreachable is set when the Location being served could not be
	// reached from this host and no reachable Location was found to move to.
	ServedUnreachable bool
}

// Relocate re-chooses where the network's binding is served from. It is
// called on an event: a Location of the gateway becoming Ready, or the
// tunnel failing, never on a timer.
//
// served is the Location the device attached to, or empty when it has not
// attached. tunnelDown says the tunnel is failing now. The binding's
// preferredLocation is replaced, and only then, when
//
//   - the binding has no preference: the platform serves it from the first
//     Location that went Ready, which may be one this host cannot reach, so
//     the Ready Locations are measured and the nearest is asked for; or
//   - the tunnel is down and the preference, or the Location being served,
//     is one no probe from this host reached, such as a gateway name with no
//     address in a family this host has: the nearest Location that answered
//     is asked for instead.
//
// A binding that has a preference and a working tunnel is left alone, and
// so is one whose Locations none answered: moving it would be a guess. The
// binding is read again at each call, so a preference another client set
// is respected. A binding that does not exist is not an error: it reports
// an empty Relocation.
func (w *Writer) Relocate(ctx context.Context, network, served string, tunnelDown bool) (Relocation, error) {
	if !validName(network) {
		return Relocation{}, errors.New("binding: the network name is not a valid resource name")
	}
	ctx, cancel := context.WithTimeout(ctx, relocateBudget)
	defer cancel()
	existing, found, err := findBinding(ctx, w.api, w.connector, network, "")
	switch {
	case errors.Is(err, ErrNotOwned):
		return Relocation{}, &OwnershipError{Resource: "connectnetworkbindings/" + Name(network, w.connector), Reason: "it belongs to another Connector"}
	case err != nil:
		return Relocation{}, err
	case !found:
		return Relocation{}, nil
	}
	b := existing.object
	result := Relocation{Gateway: b.Spec.GatewayRef, Preferred: b.Spec.PreferredLocation}
	current := b.Spec.PreferredLocation
	if result.Gateway == "" || (current != "" && !tunnelDown) {
		return result, nil
	}
	candidates, err := w.listCandidates(ctx, result.Gateway)
	if err != nil {
		return result, fmt.Errorf("list the locations of gateway %s: %w", result.Gateway, err)
	}
	// With no preference the Location being served is the one to keep when
	// it is close enough to the nearest, so that a working one is not moved.
	keep := current
	if keep == "" {
		keep = served
	}
	m := w.prober.nearest(ctx, candidates, keep)
	result.Candidates = m.Candidates
	result.Unreachable = map[string]error{}
	for location, why := range m.Failed {
		if m.unreachable(location) {
			result.Unreachable[location] = why
		}
	}
	// A preference that was measured and answers, or that nothing could
	// measure, is kept: the tunnel's failure is then not the Location's.
	if current != "" && !m.unreachable(current) && !(served != "" && m.unreachable(served)) {
		return result, nil
	}
	if m.Location == "" || m.Location == current {
		if served != "" {
			result.ServedUnreachable = m.unreachable(served)
		} else {
			result.ServedUnreachable = len(candidates) > 0 && len(result.Unreachable) == len(candidates)
		}
		w.log.Info("no reachable location of the gateway was found to move the binding to",
			"gateway", result.Gateway, "locations", len(candidates), "unreachable", unreachableList(result.Unreachable),
			"stage", "location_relocate")
		return result, nil
	}
	path := resource("connectnetworkbindings", existing.name)
	moved, err := w.preferLocation(ctx, path, &b, m.Location)
	if err != nil {
		return result, err
	}
	result.Preferred = b.Spec.PreferredLocation
	result.Moved = moved && m.Location != served
	if moved {
		w.log.Info("asked for a gateway location this host can reach", "gateway", result.Gateway, "location", m.Location,
			"was", current, "served", served, "unreachable", unreachableList(result.Unreachable), "stage", "location_relocate")
	}
	return result, nil
}

// unreachableList renders the unreachable Locations for a log line.
func unreachableList(m map[string]error) string {
	out := make([]string, 0, len(m))
	for location, why := range m {
		out = append(out, fmt.Sprintf("%s (%v)", location, why))
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}
