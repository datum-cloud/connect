package binding

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// gatewayLabel is the label a placement carries with its gateway's name.
const gatewayLabel = "connect.datum.net/gateway"

// readyCandidates lists the Locations gateway runs in that can be probed:
// the ready placements of that gateway that name their Location and
// hostname. DNS for a hostname is published only once its placement is
// Ready, so a placement that is not is left out. It returns nothing, and
// logs, when the list fails: the measurement is never worth a join.
func (w *Writer) readyCandidates(ctx context.Context, gateway string) []candidate {
	var list placementList
	if _, err := w.api.get(ctx, resource("connectgatewayplacements", ""), &list); err != nil {
		w.log.Info("could not list the gateway's locations; the platform will choose one", "gateway", gateway, "err", err)
		return nil
	}
	var out []candidate
	for _, p := range list.Items {
		owner := p.Spec.GatewayRef
		if owner == "" {
			owner = p.Metadata.Labels[gatewayLabel]
		}
		ready := find(p.Status.Conditions, "Ready")
		fresh := ready != nil && ready.Status == "True" &&
			(ready.ObservedGeneration == 0 || ready.ObservedGeneration == p.Metadata.Generation)
		location := p.Spec.LocationRef
		if owner != gateway || !fresh || p.Status.Hostname == "" || !validLabel(location) ||
			slices.ContainsFunc(out, func(c candidate) bool { return c.Location == location }) {
			continue
		}
		out = append(out, candidate{Location: location, Hostname: p.Status.Hostname})
	}
	slices.SortFunc(out, func(a, b candidate) int { return strings.Compare(a.Location, b.Location) })
	return out
}

// nearestLocation measures the gateway's ready Locations and returns the one
// to prefer, which is empty when there is none. current is the Location the
// binding prefers now, which the measurement keeps when it is close enough.
// It never fails: a measurement that finds nothing is no preference.
func (w *Writer) nearestLocation(ctx context.Context, gateway, current string) measurement {
	candidates := w.readyCandidates(ctx, gateway)
	m := w.prober.nearest(ctx, candidates, current)
	switch {
	case len(candidates) == 0:
		w.log.Info("the gateway has no ready location to measure yet", "gateway", gateway, "stage", "location_measure")
	case m.Location == "":
		w.log.Info("could not measure the connection time to the gateway's locations; the platform will choose one",
			"gateway", gateway, "locations", len(candidates), "stage", "location_measure")
	default:
		times := make([]string, 0, len(m.Times))
		for location, took := range m.Times {
			times = append(times, fmt.Sprintf("%s=%s", location, took.Round(100_000)))
		}
		slices.Sort(times)
		w.log.Info("measured the nearest gateway location", "gateway", gateway, "location", m.Location,
			"locations", len(candidates), "times", strings.Join(times, " "), "stage", "location_measure")
	}
	return m
}

// preferLocation sets the binding's spec.preferredLocation to location with
// a JSON merge patch that carries the resourceVersion read, so a binding
// that changed in between is refused with a 409. On a 409 the binding is read
// again and the patch sent once more. On success b is the patched object.
//
// A control plane that refuses it, whether it does not know the field, the
// binding is gone or the role may not update bindings, leaves the binding as
// it is: the failure is logged and false returned, and the join goes on. Only
// the end of ctx is returned as an error.
func (w *Writer) preferLocation(ctx context.Context, path string, b *bindingObject, location string) (bool, error) {
	for attempt := range 2 {
		var patch bindingPatch
		patch.Metadata.ResourceVersion = b.Metadata.ResourceVersion
		patch.Spec.PreferredLocation = location
		body, err := json.Marshal(patch)
		if err != nil {
			return false, fmt.Errorf("binding: encode the patch for %s: %w", path, err)
		}
		status, data, err := w.api.sendAs(ctx, http.MethodPatch, path, mergePatchType, body)
		if err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			w.log.Info("could not ask for the nearest location; the binding is left as it is", "binding", b.Metadata.Name, "err", err)
			return false, nil
		}
		switch {
		case status >= 200 && status <= 299:
			var updated bindingObject
			if err := json.Unmarshal(data, &updated); err != nil {
				w.log.Info("the control plane's answer to the location patch is not the expected JSON; the binding is left as it is", "binding", b.Metadata.Name)
				return false, nil
			}
			*b = updated
			return true, nil
		case status == http.StatusConflict && attempt == 0:
			var fresh bindingObject
			found, err := w.api.get(ctx, path, &fresh)
			if err != nil {
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				w.log.Info("could not read the binding again to ask for the nearest location", "binding", b.Metadata.Name, "err", err)
				return false, nil
			}
			if !found {
				return false, nil
			}
			*b = fresh
			if b.Spec.PreferredLocation == location {
				return false, nil
			}
		default:
			w.log.Info("the control plane did not take the nearest location; the binding is left as it is",
				"binding", b.Metadata.Name, "status", status, "stage", "location_patch")
			return false, nil
		}
	}
	return false, nil
}
