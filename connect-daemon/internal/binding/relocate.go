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
	// Pending is set when the binding's preference was found unreachable
	// for the first time in a row and Relocate waits for a second look
	// before it moves the binding.
	Pending bool
}

// relocateConfirm is how many looks in a row must find the preference
// unreachable before Relocate replaces it.
const relocateConfirm = 2

// miss is how many looks in a row found a network's preference unreachable.
type miss struct {
	preferred string
	looks     int
}

// missed counts a look that found the network's preference unreachable and
// returns how many in a row have, counting this one. A different preference
// starts the count over.
func (w *Writer) missed(network, preferred string) int {
	w.missMu.Lock()
	defer w.missMu.Unlock()
	if w.misses == nil {
		w.misses = map[string]miss{}
	}
	m := w.misses[network]
	if m.preferred != preferred {
		m = miss{preferred: preferred}
	}
	m.looks++
	w.misses[network] = m
	return m.looks
}

// answered forgets the count of looks for the network.
func (w *Writer) answered(network string) {
	w.missMu.Lock()
	defer w.missMu.Unlock()
	delete(w.misses, network)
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
// A preference is replaced only when two looks in a row found it
// unreachable, so that one failed measurement does not move a binding and
// back again; the first look reports Pending. An unset preference is set at
// the first look, and a preference that answers is never replaced. State for
// the count is kept in memory. A binding that has a preference and a
// working tunnel is left alone, and so is one whose Locations none
// answered: moving it would be a guess. The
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
		if !tunnelDown {
			// A working tunnel ends a run of failed looks.
			w.answered(network)
		}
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
	// A preference that was measured and answers is never replaced, and a
	// preference nothing could measure is kept: the tunnel's failure is then
	// not the Location's.
	prefAnswers := current != "" && !m.unreachable(current)
	servedBad := served != "" && m.unreachable(served)
	if prefAnswers && !servedBad {
		w.answered(network)
		return result, nil
	}
	move := !prefAnswers && m.Location != "" && m.Location != current
	confirmed := true
	if current != "" && !prefAnswers {
		confirmed = w.missed(network, current) >= relocateConfirm
	} else {
		w.answered(network)
	}
	if !move {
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
	if !confirmed {
		result.Pending = true
		w.log.Info("the binding's preferred location was not reachable; looking once more before moving it",
			"gateway", result.Gateway, "preferred", current, "stage", "location_relocate")
		return result, nil
	}
	w.answered(network)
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

// Recovered forgets the looks that found the network's preference
// unreachable: the tunnel came up, so the next failure is a new one.
func (w *Writer) Recovered(network string) { w.answered(network) }

// unreachableList renders the unreachable Locations for a log line.
func unreachableList(m map[string]error) string {
	out := make([]string, 0, len(m))
	for location, why := range m {
		out = append(out, fmt.Sprintf("%s (%v)", location, why))
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}
