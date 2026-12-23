package workloadidentity

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	galacticwi "go.datum.net/galactic/pkg/workloadidentity"
)

// NetworkRuleGVK is the rule a project writes, in a network's namespace, to let
// an issuer's workloads join that network. NSO stores it and validates it;
// this package is the only judge of it.
var NetworkRuleGVK = schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha",
	Kind: "NetworkAccessRule"}

// Why a network rule does or doesn't admit, as its Accepted condition's
// reason. Status is only a report: the one thing read back from it is
// RuleConflicting, which keeps a rule out and never lets one in.
const (
	RuleAccepted  = "Accepted"
	RuleDeleting  = "Deleting"
	RuleDisabled  = "Disabled"
	RuleNoGateway = "NoGateway"
	// RuleNetworkNotFound and RuleNetworkReplaced: no network has the rule's
	// name, or the one that has isn't the one its UID pins.
	RuleNetworkNotFound = "NetworkNotFound"
	RuleNetworkReplaced = "NetworkReplaced"
	RuleNetworkDeleting = "NetworkDeleting"
	// RuleIssuerNotUsable and RuleIssuerReplaced say the same of its issuer.
	RuleIssuerNotUsable = "IssuerNotUsable"
	RuleIssuerReplaced  = "IssuerReplaced"
	// RuleUnsupportedKeySource is a rule whose issuer's keys come, or came, from
	// an address of the project's choosing, which can change hands.
	RuleUnsupportedKeySource = ReasonUnsupportedKeySource
	// RuleKeySetStale is a rule whose issuer's keys nobody has fetched for too
	// long. It counts again by itself once they are.
	RuleKeySetStale = ReasonKeySetStale
	// RuleIssuerStatusBehind is a new or edited rule whose issuer's status
	// doesn't describe the issuer's current spec yet.
	RuleIssuerStatusBehind = "IssuerStatusBehind"
	// RuleUnsupportedIssuer is a rule on an issuer that can't be told to sign
	// for one customer: it is neither in SharedIssuers nor in dedicatedIssuers.
	RuleUnsupportedIssuer    = "UnsupportedIssuer"
	RuleSharedIssuerNeedsPin = "SharedIssuerNeedsPin"
	// RuleIssuerNeedsSubject is a rule on one customer's own issuer that doesn't
	// say which of the principals it signs for the rule lets in.
	RuleIssuerNeedsSubject        = "IssuerNeedsSubject"
	RuleUnsupportedClaims         = "UnsupportedClaims"
	RuleConflictsWithIssuerClaims = "ConflictsWithIssuerClaims"
	RuleTooManyClaims             = "TooManyClaims"
	// RuleConflicting is a rule beside another for the same issuer address and
	// network: neither admits, since a gateway holds one rule for an issuer,
	// and choosing would hide the other. So it is for as long as both are
	// enabled, whichever of them says so. A rule left alone then stays out until
	// it is edited, or disabled and enabled again, each of which needs the right
	// to use the network, so removing one rule never lets another in.
	RuleConflicting = "ConflictingRules"
	// RuleChangedDuringRead is a rule that changed while the renderer read the
	// issuers, on each of its reads (StableRules), or one for the same issuer.
	RuleChangedDuringRead = "ChangedDuringRead"
	// RuleRefused is a rule whose issuer entry, with the rule's claims merged
	// in, the gateway would refuse, by Galactic's own check. Left in, it
	// would make the gateway refuse the network's whole settings.
	RuleRefused = "Refused"
	// RuleTooLarge is a rule whose issuer the network's settings can't hold
	// beside those before it (Fit).
	RuleTooLarge = "TooLarge"
)

// MaxRequiredClaims is how many required claims one issuer may carry in a
// network's settings, its own and a rule's together: the issuer API's bound.
const MaxRequiredClaims = 16

// SharedIssuers are issuers known to sign for many customers, by exact
// address, each with the claims that carry a customer's immutable ID. A rule
// on one of them compiles only when it requires one of those claims, so no rule
// admits every customer of a platform. An issuer listed with no claim gives no
// such ID in a claim a gateway can check, so no rule on it compiles.
//
// An issuer belongs here when two of its customers get tokens with the same
// iss. A claim belongs here when the issuer documents it as an ID it never gives
// to another customer; a name can be given up and taken by someone else. No rule
// compiles on an issuer that is neither here nor one customer's own
// (dedicatedIssuers), since nothing says whom else it signs for.
var SharedIssuers = map[string][]string{
	"https://token.actions.githubusercontent.com": {"/repository_owner_id", "/repository_id", "/enterprise_id"},
	"https://gitlab.com":                          {"/namespace_id", "/project_id"},
	"https://app.terraform.io":                    {"/terraform_organization_id", "/terraform_project_id", "/terraform_workspace_id"},
	"https://app.eu.terraform.io":                 {"/terraform_organization_id", "/terraform_project_id", "/terraform_workspace_id"},
	"https://token.builds.bitrise.io":             {"/workspace_id"},
	"https://agent.buildkite.com":                 {"/organization_id", "/pipeline_id"},
	"https://oidc.codefresh.io":                   {"/account_id", "/pipeline_id"},
	"https://oidc.modal.com":                      {"/workspace_id"},
	"https://oidc.vercel.com":                     {"/owner_id", "/project_id"},
	"https://accounts.google.com":                 {"/sub"},

	"https://api.pulumi.com/oidc":                                nil,
	"https://cognito-identity.amazonaws.com":                     nil,
	"https://identity.depot.dev":                                 nil,
	"https://oauth2.sigstore.dev/auth":                           nil,
	"https://oidc-configuration.audit-log.githubusercontent.com": nil,
	"https://oidc.circleci.com":                                  nil,
	"https://proidc.upbound.io":                                  nil,
	"https://sandboxes.cloud":                                    nil,
	"https://scalr.io":                                           nil,
	"https://studio.datachain.ai/api":                            nil,
	"https://tokens.cloud.shisho.dev":                            nil,
	"https://vstoken.actions.githubusercontent.com":              nil,
}

// dedicatedIssuers are the whole addresses of the issuers a provider gives each
// of its customers, or each of their clusters. Such an issuer signs for one
// customer, but for everyone and everything that customer has there: a rule on
// one compiles only when it requires an exact subject. An address is matched as
// a whole, since another path or host of the provider needn't be a customer's.
//
// A provider belongs here when no other customer can ever get tokens with the
// same iss. So an Okta address must hold the ID of a custom authorization server,
// which is that server's own: Okta's default one has none, and would sign for
// whoever has the organization's name next. Auth0 never gives a tenant's name
// away again. A customer's own domain doesn't belong, since it can change hands.
var dedicatedIssuers = []*regexp.Regexp{
	// EKS, AKS and GKE clusters.
	regexp.MustCompile(`^https://oidc\.eks\.[a-z0-9-]+\.amazonaws\.com/id/[0-9A-F]{32}$`),
	regexp.MustCompile(`^https://[a-z0-9-]+\.oic\.prod-aks\.azure\.com/` + guid + `/` + guid + `/$`),
	regexp.MustCompile(`^https://container\.googleapis\.com/v1/projects/[a-z][a-z0-9-]*/locations/[a-z][a-z0-9-]*/clusters/[a-z][a-z0-9-]*$`),
	// Okta custom authorization servers, Auth0 tenants and AWS accounts.
	regexp.MustCompile(`^https://` + label + `\.okta\.com/oauth2/aus[0-9A-Za-z]+$`),
	regexp.MustCompile(`^https://` + label + `(\.(us|eu|au|jp|ca|uk))?\.auth0\.com/$`),
	regexp.MustCompile(`^https://` + label + `\.tokens\.sts\.global\.api\.aws$`),
}

const label = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`

const guid = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

// claimPath is a condition's path that a gateway can enforce: one top-level
// claim, named without JSON Pointer escapes. The claim's name is the path
// without its leading slash.
var claimPath = regexp.MustCompile(`^/[^/~]{1,128}$`)

// RuleVerdict says whether one network rule is compiled into a network, and
// why.
type RuleVerdict struct {
	Name string
	UID  types.UID
	// Generation is the rule's generation judged.
	Generation int64
	Compiled   bool
	Reason     string
	// Detail explains a rule left out.
	Detail string
}

// NetworkIdentity names the network being compiled: its namespace and name
// in the project, and its UID. A network being deleted (Deleting) counts as
// gone: no rule compiles into it.
type NetworkIdentity struct {
	Namespace, Name, UID string
	Deleting             bool
}

// candidate is a rule that passed every check of its own.
type candidate struct {
	name    string
	uid     types.UID
	created time.Time
	// generation is the rule's generation judged.
	generation int64
	issuer     Issuer
	claims     map[string]string
	// held says it was left out over a conflict and hasn't changed since. It
	// still counts against another rule: its rival may have been judged with it
	// and not reported on yet.
	held bool
}

// DeliveredClaims are the required claims a network's settings already list,
// by gateway rule name.
type DeliveredClaims map[string]map[string]string

// CompileRules returns what network's settings list: for each network rule
// that admits there, its issuer with the rule's claims merged into its own
// required claims, and Rule naming the gateway rule after the network rule and
// its UID, so an edit keeps the name and another rule never has it. issuers
// are the project's usable issuers, and judged the verdict on every issuer,
// which explains a rule on one left out (Select). An issuer no rule names on the
// network isn't listed there, so a network with no rule admits no one. Only
// rules that name this network get a verdict.
//
// A rule is compiled when it isn't being deleted or disabled, the network and
// the issuer it names have the UIDs it pins, the network isn't being deleted
// and the issuer is usable. Its conditions must be ones a gateway enforces: at
// least one, each on a single top-level claim with operator In and exactly one
// value. Merged with the issuer's own, no claim may have two values and there
// may be at most MaxRequiredClaims. A rule on an issuer in SharedIssuers must
// require one of its customer claims, and one on a customer's own issuer an exact
// subject; no other issuer's rules compile. While the issuer's status is behind
// its spec, a rule is compiled only with the claims delivered already. Two such
// rules for one issuer address are both left out (RuleConflicting), and one
// left alone since is until it changes (Held).
func CompileRules(rules []unstructured.Unstructured, issuers []Issuer, judged []Verdict, network NetworkIdentity,
	delivered DeliveredClaims) ([]Issuer, []RuleVerdict) {
	byName := make(map[string]Issuer, len(issuers))
	for _, issuer := range issuers {
		byName[issuer.Name] = issuer
	}
	leftOut := map[string]Verdict{}
	for _, v := range judged {
		if !v.Use {
			leftOut[v.Name] = v
		}
	}
	var verdicts []RuleVerdict
	byURL := map[string][]candidate{}
	for i := range rules {
		u := &rules[i]
		if !namesNetwork(u, network) {
			continue
		}
		c, reason, detail := judgeRule(u, byName, leftOut, network, delivered)
		if reason != "" {
			if Held(u) && reason != RuleDeleting && reason != RuleDisabled {
				// Another reason would forget the conflict.
				reason, detail = RuleConflicting, heldDetail
			}
			verdicts = append(verdicts, RuleVerdict{Name: u.GetName(), UID: u.GetUID(), Generation: u.GetGeneration(), Reason: reason, Detail: detail})
			continue
		}
		byURL[c.issuer.URL] = append(byURL[c.issuer.URL], c)
	}
	var compiled []Issuer
	for _, candidates := range byURL {
		if len(candidates) > 1 {
			detail := conflictDetail(candidates)
			for _, c := range candidates {
				verdicts = append(verdicts, RuleVerdict{Name: c.name, UID: c.uid, Generation: c.generation, Reason: RuleConflicting,
					Detail: detail})
			}
			continue
		}
		c := candidates[0]
		if c.held {
			verdicts = append(verdicts, RuleVerdict{Name: c.name, UID: c.uid, Generation: c.generation, Reason: RuleConflicting,
				Detail: heldDetail})
			continue
		}
		issuer, err := withClaims(c.issuer, c.claims)
		if err != nil {
			verdicts = append(verdicts, RuleVerdict{Name: c.name, UID: c.uid, Generation: c.generation, Reason: RuleRefused, Detail: err.Error()})
			continue
		}
		issuer.Rule, issuer.created = GatewayRuleName(c.name, c.uid), c.created
		compiled = append(compiled, issuer)
		verdicts = append(verdicts, RuleVerdict{Name: c.name, UID: c.uid, Generation: c.generation, Compiled: true, Reason: RuleAccepted})
	}
	sort.Slice(compiled, func(i, j int) bool { return compiled[i].Name < compiled[j].Name })
	sort.Slice(verdicts, func(i, j int) bool { return verdicts[i].Name < verdicts[j].Name })
	return compiled, verdicts
}

// heldDetail explains a rule left alone after a conflict.
const heldDetail = "another rule named the same issuer and network: edit this rule, or disable and enable it, to use " +
	"it again"

// maxConflictNames is how many of the rules in a conflict its message names: a
// condition's message has a limit, and one over it would never be written.
const maxConflictNames = 5

// conflictDetail explains a conflict among candidates.
func conflictDetail(candidates []candidate) string {
	names := make([]string, 0, len(candidates))
	for _, c := range candidates {
		names = append(names, c.name)
	}
	sort.Strings(names)
	listed := strings.Join(names[:min(len(names), maxConflictNames)], ", ")
	if more := len(names) - maxConflictNames; more > 0 {
		listed += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("%d rules name the same issuer and network, so none of them admits: %s. Disable or delete all but "+
		"one, then edit that one, or disable and enable it", len(names), listed)
}

// ReliesOnDelivered reports whether CompileRules would let one of rules into
// network only for being delivered already: its issuer's status is behind the
// issuer's spec. What is delivered must then be known at every Location.
func ReliesOnDelivered(rules []unstructured.Unstructured, issuers []Issuer, network NetworkIdentity) bool {
	return slices.ContainsFunc(rules, func(rule unstructured.Unstructured) bool {
		return namesNetwork(&rule, network) && slices.ContainsFunc(issuers, func(issuer Issuer) bool {
			return issuer.lagging && issuer.Name == issuerOf(&rule)
		})
	})
}

// GatewayRuleName is the gateway rule of the network rule name, uid.
func GatewayRuleName(name string, uid types.UID) string {
	return NetworkRuleGVK.Kind + "/" + name + "/" + string(uid)
}

// StableRules returns the rules of after unchanged since before (the same UID
// and resourceVersion), and those naming network that changed or appeared
// between the two reads. A renderer that reads rules, then issuers, then rules
// again compiles only the unchanged ones: each held its state throughout the
// issuer read, so no rule is paired with an issuer status from after the rule
// changed. A rule naming the same issuer as a changed one is left out with it,
// so neither of two contenders admits for as long as the other keeps changing.
func StableRules(before, after []unstructured.Unstructured, network NetworkIdentity) ([]unstructured.Unstructured,
	[]RuleVerdict) {
	read := make(map[types.UID]string, len(before))
	for i := range before {
		read[before[i].GetUID()] = before[i].GetResourceVersion()
	}
	changedIssuer := map[string]bool{}
	for i := range after {
		u := &after[i]
		if version, ok := read[u.GetUID()]; (!ok || version != u.GetResourceVersion()) && namesNetwork(u, network) {
			changedIssuer[issuerOf(u)] = true
		}
	}
	var stable []unstructured.Unstructured
	var changed []RuleVerdict
	for i := range after {
		u := &after[i]
		if namesNetwork(u, network) && changedIssuer[issuerOf(u)] {
			changed = append(changed, RuleVerdict{Name: u.GetName(), UID: u.GetUID(), Generation: u.GetGeneration(), Reason: RuleChangedDuringRead,
				Detail: "it, or another rule for its issuer, changed while the issuers were read"})
			continue
		}
		stable = append(stable, *u)
	}
	return stable, changed
}

func issuerOf(u *unstructured.Unstructured) string {
	name, _, _ := unstructured.NestedString(u.Object, "spec", "issuerRef", "name")
	return name
}

// namesNetwork reports whether u, a rule in the network's namespace, names it.
func namesNetwork(u *unstructured.Unstructured, network NetworkIdentity) bool {
	name, _, _ := unstructured.NestedString(u.Object, "spec", "networkRef", "name")
	return u.GetNamespace() == network.Namespace && name == network.Name
}

// JudgeReference says why a rule can't admit into network whatever its issuer,
// or nothing: the rule is being deleted or disabled, it was left out over a
// conflict and hasn't changed since, or the network isn't the one it pins. The
// conflict comes before anything about the network, and every report on a rule
// goes through here, since a report with another reason would forget it.
// exists is false when no network has the rule's name.
func JudgeReference(u *unstructured.Unstructured, network NetworkIdentity, exists bool) (reason, detail string) {
	if reason, detail := judgeAlone(u); reason != "" {
		return reason, detail
	}
	return judgeNetwork(u, network, exists)
}

// judgeAlone says why a rule can't admit whatever its issuer and network.
func judgeAlone(u *unstructured.Unstructured) (reason, detail string) {
	spec, _ := u.Object["spec"].(map[string]any)
	disabled, found := spec["disabled"]
	switch {
	case u.GetDeletionTimestamp() != nil:
		return RuleDeleting, ""
	case found && disabled != false:
		// true, or not a boolean: fail closed.
		return RuleDisabled, "spec.disabled is set"
	case Held(u):
		return RuleConflicting, heldDetail
	}
	return "", ""
}

// judgeNetwork says why the network a rule names isn't one it can admit into.
func judgeNetwork(u *unstructured.Unstructured, network NetworkIdentity, exists bool) (reason, detail string) {
	uid, _, _ := unstructured.NestedString(u.Object, "spec", "networkRef", "uid")
	switch {
	case !exists:
		return RuleNetworkNotFound, "no network " + network.Name + " in this namespace"
	case uid == "" || uid != network.UID:
		return RuleNetworkReplaced, "network " + network.Name + " isn't the one the rule's networkRef.uid names"
	case network.Deleting:
		return RuleNetworkDeleting, "the network is being deleted"
	}
	return "", ""
}

// Held reports whether u was left out over a conflict and hasn't been edited
// since, by its own Accepted condition.
func Held(u *unstructured.Unstructured) bool {
	accepted, _ := condition(u, RuleAccepted)
	return accepted.status == "False" && accepted.reason == RuleConflicting && accepted.generation == u.GetGeneration()
}

// HoldRules returns rules with each of unrecorded, by UID and generation, as Held
// reports it: left out over a conflict that may not be on record. Such a rule is a
// copy, for judging only, that has no other condition. rules aren't changed.
func HoldRules(rules []unstructured.Unstructured, unrecorded map[types.UID]int64) []unstructured.Unstructured {
	if len(unrecorded) == 0 {
		return rules
	}
	held := slices.Clone(rules)
	for i := range held {
		u := &held[i]
		if generation, found := unrecorded[u.GetUID()]; !found || generation != u.GetGeneration() {
			continue
		}
		u = u.DeepCopy()
		u.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": RuleAccepted, "status": "False",
			"reason": RuleConflicting, "observedGeneration": u.GetGeneration()}}}
		held[i] = *u
	}
	return held
}

// AdmittingRules are the claims each of rules that may admit into network
// requires, by its gateway rule's name, whatever its issuer. known is false when
// the network couldn't be read, so only its name is: nothing else about it then
// keeps a rule out.
func AdmittingRules(rules []unstructured.Unstructured, network NetworkIdentity, known bool) map[string]map[string]string {
	admitting := map[string]map[string]string{}
	for i := range rules {
		u := &rules[i]
		if !namesNetwork(u, network) {
			continue
		}
		reason, _ := judgeAlone(u)
		if reason == "" && known {
			reason, _ = judgeNetwork(u, network, true)
		}
		if reason != "" {
			continue
		}
		if claims, detail := conditionClaims(u); detail == "" {
			admitting[GatewayRuleName(u.GetName(), u.GetUID())] = claims
		}
	}
	return admitting
}

// judgeRule returns u as a candidate for network, or why it is left out. That
// it is held is on the candidate, not a reason: it still counts against others.
func judgeRule(u *unstructured.Unstructured, issuers map[string]Issuer, leftOut map[string]Verdict,
	network NetworkIdentity, delivered DeliveredClaims) (candidate, string, string) {
	out := func(reason, detail string) (candidate, string, string) { return candidate{}, reason, detail }
	reason, detail := JudgeReference(u, network, true)
	if reason == RuleConflicting {
		reason, detail = judgeNetwork(u, network, true)
	}
	if reason != "" {
		return out(reason, detail)
	}
	issuerName := issuerOf(u)
	issuer, ok := issuers[issuerName]
	if !ok {
		switch v := leftOut[issuerName]; v.Reason {
		case ReasonUnsupportedKeySource, ReasonKeySetStale:
			return out(v.Reason, "issuer "+issuerName+": "+v.Detail)
		}
		return out(RuleIssuerNotUsable, "issuer "+issuerName+" is missing, not Ready, disabled or shares its address")
	}
	if uid, _, _ := unstructured.NestedString(u.Object, "spec", "issuerRef", "uid"); uid == "" || uid != issuer.UID {
		return out(RuleIssuerReplaced, "issuer "+issuerName+" isn't the one the rule's issuerRef.uid names")
	}
	claims, unsupported := conditionClaims(u)
	if unsupported != "" {
		return out(RuleUnsupportedClaims, unsupported)
	}
	if reason, detail := judgeIssuer(issuer.URL, claims); reason != "" {
		return out(reason, detail)
	}
	merged := maps.Clone(issuer.Claims)
	if merged == nil {
		merged = map[string]string{}
	}
	for name, value := range claims {
		if own, found := merged[name]; found && own != value {
			return out(RuleConflictsWithIssuerClaims, "the issuer requires claim "+name+" with another value")
		}
		merged[name] = value
	}
	if len(merged) > MaxRequiredClaims {
		return out(RuleTooManyClaims, fmt.Sprintf("%d required claims, over %d", len(merged), MaxRequiredClaims))
	}
	if listed, found := delivered[GatewayRuleName(u.GetName(), u.GetUID())]; issuer.lagging &&
		(!found || !maps.Equal(listed, merged)) {
		return out(RuleIssuerStatusBehind, "issuer "+issuerName+"'s status doesn't describe its latest change yet")
	}
	return candidate{name: u.GetName(), uid: u.GetUID(), generation: u.GetGeneration(), created: u.GetCreationTimestamp().Time, issuer: issuer,
		claims: merged, held: Held(u)}, "", ""
}

// judgeIssuer says why a rule that requires claims can't admit from the issuer
// at address, or nothing: the claims must keep out the issuer's other customers,
// or, for one customer's own issuer, its other principals. An issuer that isn't
// known to be either is refused whatever the rule requires. An empty value pins
// nothing.
func judgeIssuer(address string, claims map[string]string) (reason, detail string) {
	if paths, shared := SharedIssuers[address]; shared {
		switch {
		case len(paths) == 0:
			return RuleSharedIssuerNeedsPin,
				"the issuer signs for many customers, and its tokens name none by an ID a rule can require"
		case !slices.ContainsFunc(paths, func(path string) bool { return claims[path[1:]] != "" }):
			return RuleSharedIssuerNeedsPin,
				"the issuer signs for many customers: a condition must require one of " + strings.Join(paths, ", ")
		}
		return "", ""
	}
	if !slices.ContainsFunc(dedicatedIssuers, func(form *regexp.Regexp) bool { return form.MatchString(address) }) {
		return RuleUnsupportedIssuer, "the issuer may sign for others too, now or later. A rule can use an EKS, AKS or GKE " +
			"cluster, an Okta custom authorization server other than the default one, an Auth0 tenant or an AWS account, " +
			"each at the provider's own address and not a custom domain. Ask for another to be added"
	}
	if claims["sub"] == "" {
		return RuleIssuerNeedsSubject,
			"the issuer signs for everyone and everything its owner has there: a condition must require an exact /sub"
	}
	return "", ""
}

// conditionClaims returns u's conditions as the claims they require, or why a
// gateway can't enforce them.
func conditionClaims(u *unstructured.Unstructured) (map[string]string, string) {
	conditions, _, err := unstructured.NestedSlice(u.Object, "spec", "claims")
	if err != nil || len(conditions) == 0 {
		return nil, "a rule needs at least one condition"
	}
	claims := map[string]string{}
	for _, raw := range conditions {
		c, _ := raw.(map[string]any)
		path, _ := c["path"].(string)
		values, _ := c["values"].([]any)
		value, isString := "", false
		if len(values) == 1 {
			value, isString = values[0].(string)
		}
		switch {
		case !claimPath.MatchString(path):
			return nil, fmt.Sprintf("path %q is not one top-level claim", path)
		case c["operator"] != "In" || !isString:
			return nil, fmt.Sprintf("the condition on %s is not In with exactly one value", path)
		}
		name := path[1:]
		if earlier, found := claims[name]; found && earlier != value {
			return nil, "two conditions require claim " + name + " with different values"
		}
		claims[name] = value
	}
	return claims, ""
}

// withClaims returns issuer with its entry's required claims replaced by
// claims, checked as the gateway loads it.
func withClaims(issuer Issuer, claims map[string]string) (Issuer, error) {
	var entry map[string]json.RawMessage
	if err := json.Unmarshal(issuer.Entry, &entry); err != nil {
		return Issuer{}, err
	}
	delete(entry, "requiredClaims")
	if len(claims) > 0 {
		data, err := json.Marshal(claims)
		if err != nil {
			return Issuer{}, err
		}
		entry["requiredClaims"] = data
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return Issuer{}, err
	}
	if err := galacticwi.CheckIssuer(data); err != nil {
		return Issuer{}, err
	}
	issuer.Claims, issuer.Entry = claims, data
	return issuer, nil
}
