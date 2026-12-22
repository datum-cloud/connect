package workloadidentity

import "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

// ProjectSuspended reports whether a Milo Project is suspended: a Suspended
// condition that is True, or any suspension in status.suspensions. Suspensions
// that aren't a list, null included, count as one, so an unreadable status
// fails closed. A suspended project renders no issuer.
func ProjectSuspended(project *unstructured.Unstructured) bool {
	status, _ := project.Object["status"].(map[string]any)
	if suspensions, found := status["suspensions"]; found {
		list, ok := suspensions.([]any)
		if !ok || len(list) > 0 {
			return true
		}
	}
	conditions, _ := status["conditions"].([]any)
	for _, raw := range conditions {
		if c, _ := raw.(map[string]any); c["type"] == "Suspended" && c["status"] == "True" {
			return true
		}
	}
	return false
}
