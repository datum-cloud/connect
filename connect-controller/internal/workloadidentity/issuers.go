// Package workloadidentity renders each network's workload identity
// configuration for Galactic's cells: which of a project's registered issuers
// count, and the exact configuration bytes a cell's gateway loads, without the
// network, which the cell adds.
package workloadidentity

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	galacticwi "go.datum.net/galactic/pkg/workloadidentity"
)

// Why an issuer is rendered or left out.
const (
	ReasonUsable                 = "Usable"
	ReasonLaggingStatusKept      = "LaggingStatusKept"
	ReasonProjectSuspended       = "ProjectSuspended"
	ReasonDeleting               = "Deleting"
	ReasonDisabled               = "Disabled"
	ReasonNotReady               = "NotReady"
	ReasonNonStringRequiredClaim = "NonStringRequiredClaim"
	ReasonKeySetMissing          = "KeySetMissing"
	ReasonDuplicateIssuer        = "DuplicateIssuer"
	// ReasonRefused is an issuer the gateway would refuse, by Galactic's own
	// check. Left in, it would make the gateway refuse the whole configuration.
	ReasonRefused = "Refused"
)

// Issuer is one issuer to render: its entry in the configuration's issuers.
type Issuer struct {
	// Name is the issuer's resource name, unique in its project.
	Name string
	// UID is the issuer object's UID, which a network rule records.
	UID string
	// URL is its exact iss value.
	URL string
	// Claims are the required claims its entry carries: the issuer's own,
	// and, once a network rule is compiled into it, the rule's too.
	Claims map[string]string
	// Entry is the configuration's member for it, which Galactic's
	// CheckIssuer accepts.
	Entry json.RawMessage
	// Rule names the gateway rule that grants the network's routes to the
	// issuer's workloads: the network rule compiled into it (CompileRules).
	Rule string
	// created is when that network rule was created, which orders issuers a
	// network's settings can't all hold (Fit).
	created time.Time
	// lagging is an issuer whose status describes an earlier version of its
	// spec: it admits only what is delivered already.
	lagging bool
}

// before orders issuers a network's settings can't all hold: the one whose
// network rule is older first, then by the rule's name.
func (a Issuer) before(b Issuer) bool {
	if !a.created.Equal(b.created) {
		return a.created.Before(b.created)
	}
	return a.Rule < b.Rule
}

// Verdict says whether one issuer is rendered, and why.
type Verdict struct {
	Name   string
	Use    bool
	Reason string
	// Detail explains a Refused issuer.
	Detail string
}

// Select judges one project's WorkloadIdentityIssuers and returns the usable
// ones, by name, and a verdict for each issuer. One issuer that can't be used
// is left out on its own and never stops the others.
//
// The rule, in order: a suspended project, an issuer being deleted, or one
// whose spec.disabled is anything but false or absent is left out, whatever
// its status says. Then its status: Ready True, string required claims and a
// key set. A status behind its spec is kept, since leaving the issuer out
// would end its live sessions. Two usable issuers with one URL are both left
// out, since neither can stand in for the other. Whether the project proved it
// owns the issuer's domain doesn't matter here: a network rule decides whose
// tokens join a network.
func Select(issuers []unstructured.Unstructured, projectSuspended bool) ([]Issuer, []Verdict) {
	verdicts := make([]Verdict, 0, len(issuers))
	var usable []Issuer
	byURL := map[string][]int{}
	for i := range issuers {
		issuer, verdict := judge(&issuers[i], projectSuspended)
		if verdict.Use {
			byURL[issuer.URL] = append(byURL[issuer.URL], len(verdicts))
			usable = append(usable, issuer)
		}
		verdicts = append(verdicts, verdict)
	}
	var selected []Issuer
	for _, issuer := range usable {
		if indexes := byURL[issuer.URL]; len(indexes) > 1 {
			for _, i := range indexes {
				verdicts[i] = Verdict{Name: verdicts[i].Name, Reason: ReasonDuplicateIssuer}
			}
			continue
		}
		selected = append(selected, issuer)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].Name < selected[j].Name })
	return selected, verdicts
}

func judge(u *unstructured.Unstructured, projectSuspended bool) (Issuer, Verdict) {
	name := u.GetName()
	out := func(reason string) (Issuer, Verdict) { return Issuer{}, Verdict{Name: name, Reason: reason} }
	switch {
	case projectSuspended:
		return out(ReasonProjectSuspended)
	case u.GetDeletionTimestamp() != nil:
		return out(ReasonDeleting)
	}
	spec, _ := u.Object["spec"].(map[string]any)
	if disabled, found := spec["disabled"]; found && disabled != false {
		// true, or not a boolean: fail closed.
		return out(ReasonDisabled)
	}
	if ready, _ := condition(u, "Ready"); ready.status != "True" {
		return out(ReasonNotReady)
	}
	claims, found, err := unstructured.NestedFieldNoCopy(u.Object, "status", "requiredClaims")
	if err != nil {
		return out(ReasonNonStringRequiredClaim)
	}
	required := map[string]string{}
	if found && claims != nil {
		values, ok := claims.(map[string]any)
		if !ok {
			return out(ReasonNonStringRequiredClaim)
		}
		for claim, value := range values {
			text, ok := value.(string)
			if !ok {
				return out(ReasonNonStringRequiredClaim)
			}
			required[claim] = text
		}
	}
	keySet, _, _ := unstructured.NestedString(u.Object, "status", "keySet")
	if keySet == "" {
		return out(ReasonKeySetMissing)
	}
	entry, url, err := entryFor(u, keySet, required)
	if err == nil {
		err = galacticwi.CheckIssuer(entry)
	}
	if err != nil {
		return Issuer{}, Verdict{Name: name, Reason: ReasonRefused, Detail: err.Error()}
	}
	reason, lagging := ReasonUsable, u.GetGeneration() != observedGeneration(u)
	if lagging {
		reason = ReasonLaggingStatusKept
	}
	return Issuer{Name: name, UID: string(u.GetUID()), URL: url, Claims: required, Entry: entry, lagging: lagging},
		Verdict{Name: name, Use: true, Reason: reason}
}

// entryFor is the configuration's issuers member for u, from its status: the
// issuer reads the whole contract from there, required claims included.
func entryFor(u *unstructured.Unstructured, keySet string, required map[string]string) (json.RawMessage, string, error) {
	url, _, _ := unstructured.NestedString(u.Object, "status", "issuer")
	lifetime, _, _ := unstructured.NestedString(u.Object, "status", "maxTokenLifetime")
	tokens, err := time.ParseDuration(lifetime)
	if err != nil {
		return nil, "", fmt.Errorf("status.maxTokenLifetime %q: %w", lifetime, err)
	}
	if !json.Valid([]byte(keySet)) {
		return nil, "", errors.New("status.keySet is not JSON")
	}
	entry := map[string]any{
		"uid":                     string(u.GetUID()),
		"issuer":                  url,
		"keys":                    json.RawMessage(keySet),
		"maxTokenLifetimeSeconds": int64(tokens / time.Second),
	}
	if len(required) > 0 {
		entry["requiredClaims"] = required
	}
	if device, found, _ := unstructured.NestedString(u.Object, "status", "deviceCredentials", "maxLifetime"); found {
		life, err := time.ParseDuration(device)
		if err != nil {
			return nil, "", fmt.Errorf("status.deviceCredentials.maxLifetime %q: %w", device, err)
		}
		entry["deviceCredentialMaxLifetimeSeconds"] = int64(life / time.Second)
	}
	data, err := json.Marshal(entry)
	return data, url, err
}

type conditionState struct {
	status string
	reason string
	// generation is the condition's own observedGeneration: the spec
	// generation it was set for.
	generation int64
}

// condition returns the status condition of type kind, and whether u has one.
func condition(u *unstructured.Unstructured, kind string) (conditionState, bool) {
	conditions, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, raw := range conditions {
		c, _ := raw.(map[string]any)
		if c["type"] != kind {
			continue
		}
		status, _ := c["status"].(string)
		generation, _ := c["observedGeneration"].(int64)
		reason, _ := c["reason"].(string)
		return conditionState{status: status, reason: reason, generation: generation}, true
	}
	return conditionState{}, false
}

func observedGeneration(u *unstructured.Unstructured) int64 {
	generation, _, _ := unstructured.NestedInt64(u.Object, "status", "observedGeneration")
	return generation
}
