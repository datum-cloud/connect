package workloadidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticwi "go.datum.net/galactic/pkg/workloadidentity"
)

// deliveredIssuer is what a delivered issuer entry holds that a withdrawal
// can narrow.
type deliveredIssuer struct {
	UID            string            `json:"uid"`
	Issuer         string            `json:"issuer"`
	Keys           json.RawMessage   `json:"keys"`
	MaxLifetime    int64             `json:"maxTokenLifetimeSeconds"`
	RequiredClaims map[string]string `json:"requiredClaims"`
	DeviceLifetime *int64            `json:"deviceCredentialMaxLifetimeSeconds"`
}

// Delivered returns the required claims each of a network's gateway rules is
// delivered with, over every Location, from the settings on the hub. A rule
// delivered with two sets of claims is left out, so it isn't taken for one
// already admitted, and so is one in settings that can't be read: Write
// reports those.
func (w *Writer) Delivered(ctx context.Context, project, namespace, network string) (DeliveredClaims, error) {
	objects, err := w.networkObjects(ctx, project, namespace, network)
	if err != nil {
		return nil, err
	}
	delivered, differs := DeliveredClaims{}, map[string]bool{}
	for i := range objects {
		settings, err := settingsOf(&objects[i])
		if err != nil {
			continue
		}
		claims := map[string]map[string]string{}
		for _, entry := range settings.Issuers {
			var issuer deliveredIssuer
			if json.Unmarshal(entry, &issuer) == nil {
				claims[issuer.Issuer] = issuer.RequiredClaims
			}
		}
		for _, rule := range settings.Rules {
			own := claims[rule.Subject.Issuer]
			if earlier, found := delivered[rule.Name]; found && !maps.Equal(earlier, own) {
				differs[rule.Name] = true
			}
			delivered[rule.Name] = own
		}
	}
	for name := range differs {
		delete(delivered, name)
	}
	return delivered, nil
}

// Allowed is what a project still allows on a network, as far as it can be
// read. What can't be read takes nothing away.
type Allowed struct {
	// Issuers are the project's usable issuers, each with at least the claims
	// it requires itself, unless IssuersUnread.
	Issuers       []Issuer
	IssuersUnread bool
	// Rules are the claims each network rule that still admits requires, by its
	// gateway rule's name, unless RulesUnread.
	Rules       map[string]map[string]string
	RulesUnread bool
}

// AllowedBy is what issuers, compiled from a network's rules (CompileRules),
// allow.
func AllowedBy(issuers []Issuer) Allowed {
	allowed := Allowed{Issuers: issuers, Rules: map[string]map[string]string{}}
	for _, issuer := range issuers {
		allowed.Rules[issuer.Rule] = issuer.Claims
	}
	return allowed
}

// Reduce withdraws from a network's delivered settings, at every Location,
// what its project no longer allows, for a renderer that can't deliver the
// network there in full. It only ever takes away: an issuer stays only while
// its rule still admits, and while the same issuer, by UID and address, is
// usable and still accepts tokens and devices as long as it did, and neither
// requires a claim the settings don't already require. Of its keys, those
// both delivered and current stay. Everything else, renderedAt included, stays
// as delivered, so cells stop admitting an hour after the last full pass. An
// object being revoked is left alone, as is one in except, by name. It returns
// the objects it changed. One it can't read or write doesn't hold back the
// others.
func (w *Writer) Reduce(ctx context.Context, project, namespace, network string, allowed Allowed,
	except map[string]bool) ([]string, error) {
	objects, err := w.networkObjects(ctx, project, namespace, network)
	if err != nil {
		return nil, err
	}
	byURL := make(map[string]Issuer, len(allowed.Issuers))
	for _, issuer := range allowed.Issuers {
		byURL[issuer.URL] = issuer
	}
	var reduced []string
	var errs []error
	for i := range objects {
		object := &objects[i]
		if enabled, _, _ := unstructured.NestedBool(object.Object, "spec", "enabled"); !enabled || except[object.GetName()] {
			continue
		}
		settings, err := settingsOf(object)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !settings.reduce(allowed, byURL) {
			continue
		}
		settings.Revision++
		data, err := json.Marshal(settings)
		if err == nil {
			_, err = galacticwi.CheckConfiguration(data)
		}
		if err == nil {
			err = unstructured.SetNestedField(object.Object, string(data), "spec", "configuration")
		}
		if err == nil {
			err = w.Hub.Update(ctx, object)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", object.GetName(), err))
			continue
		}
		reduced = append(reduced, object.GetName())
	}
	return reduced, errors.Join(errs...)
}

// reduce drops from c what is no longer allowed, whose usable issuers are
// byURL, and reports whether it dropped anything.
func (c *configuration) reduce(allowed Allowed, byURL map[string]Issuer) bool {
	changed := false
	issuers, kept := []json.RawMessage{}, map[string]bool{}
	named := map[string]string{}
	for _, r := range c.Rules {
		named[r.Subject.Issuer] = r.Name
	}
	for _, entry := range c.Issuers {
		var was deliveredIssuer
		if err := json.Unmarshal(entry, &was); err != nil {
			changed = true
			continue
		}
		narrowed, same := entry, true
		if claims, admits := allowed.Rules[named[was.Issuer]]; !allowed.RulesUnread && (!admits || !within(claims, was.RequiredClaims)) {
			narrowed, same = nil, false
		}
		if narrowed != nil && !allowed.IssuersUnread {
			narrowed, same = narrow(entry, was, byURL)
		}
		changed = changed || !same
		if narrowed != nil {
			issuers = append(issuers, narrowed)
			kept[was.Issuer] = true
		}
	}
	rules := []rule{}
	for _, r := range c.Rules {
		if kept[r.Subject.Issuer] {
			rules = append(rules, r)
		} else {
			changed = true
		}
	}
	c.Issuers, c.Rules = issuers, rules
	return changed
}

// within reports whether delivered requires every claim of claims, with the
// same value.
func within(claims, delivered map[string]string) bool {
	for claim, value := range claims {
		if have, found := delivered[claim]; !found || have != value {
			return false
		}
	}
	return true
}

// narrow returns entry, which was, with only the keys its issuer still has, or
// nil when the issuer must go, and whether entry is unchanged. A shorter
// lifetime, or devices no longer accepted, drops the issuer: a gateway ends no
// live session for either.
func narrow(entry json.RawMessage, was deliveredIssuer, usable map[string]Issuer) (json.RawMessage, bool) {
	var now deliveredIssuer
	current, ok := usable[was.Issuer]
	if !ok || current.UID != was.UID || json.Unmarshal(current.Entry, &now) != nil ||
		now.MaxLifetime < was.MaxLifetime ||
		was.DeviceLifetime != nil && (now.DeviceLifetime == nil || *now.DeviceLifetime < *was.DeviceLifetime) ||
		!within(current.Claims, was.RequiredClaims) {
		return nil, false
	}
	delivered, err := keysOf(was.Keys)
	if err != nil {
		return nil, false
	}
	have, err := keysOf(now.Keys)
	if err != nil {
		return nil, false
	}
	remaining := map[string]bool{}
	for _, key := range have {
		remaining[canonical(key)] = true
	}
	keys := []json.RawMessage{}
	for _, key := range delivered {
		if remaining[canonical(key)] {
			keys = append(keys, key)
		}
	}
	switch len(keys) {
	case 0:
		return nil, false
	case len(delivered):
		return entry, true
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(entry, &members); err != nil {
		return nil, false
	}
	set, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		return nil, false
	}
	members["keys"] = set
	narrowed, err := json.Marshal(members)
	if err != nil {
		return nil, false
	}
	return narrowed, false
}

func keysOf(set json.RawMessage) ([]json.RawMessage, error) {
	var keys struct {
		Keys []json.RawMessage `json:"keys"`
	}
	err := json.Unmarshal(set, &keys)
	return keys.Keys, err
}

// canonical is key with its members in one order, or the bytes as they are.
func canonical(key json.RawMessage) string {
	var members map[string]any
	if json.Unmarshal(key, &members) != nil {
		return string(key)
	}
	data, err := json.Marshal(members)
	if err != nil {
		return string(key)
	}
	return string(data)
}

// networkObjects returns the objects on the hub that deliver a network, one
// for each Location.
func (w *Writer) networkObjects(ctx context.Context, project, namespace, network string) ([]unstructured.Unstructured,
	error) {
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(NetworkWorkloadIdentityGVK.GroupVersion().WithKind(NetworkWorkloadIdentityGVK.Kind + "List"))
	if err := w.Hub.List(ctx, &list, client.InNamespace(w.Namespace)); err != nil {
		return nil, err
	}
	var objects []unstructured.Unstructured
	for i := range list.Items {
		parts := strings.Split(list.Items[i].GetAnnotations()[AnnotationNetwork], "/")
		if len(parts) == 4 && parts[0] == project && parts[1] == namespace && parts[2] == network {
			objects = append(objects, list.Items[i])
		}
	}
	return objects, nil
}

func settingsOf(object *unstructured.Unstructured) (*configuration, error) {
	data, _, _ := unstructured.NestedString(object.Object, "spec", "configuration")
	settings := &configuration{}
	if err := json.Unmarshal([]byte(data), settings); err != nil {
		return nil, fmt.Errorf("%s: the delivered configuration: %w", object.GetName(), err)
	}
	return settings, nil
}
