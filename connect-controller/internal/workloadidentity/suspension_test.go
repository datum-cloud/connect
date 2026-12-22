package workloadidentity

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestProjectSuspended(t *testing.T) {
	suspended := map[string]any{"type": "Suspended", "status": "True"}
	resumed := map[string]any{"type": "Suspended", "status": "False"}
	for name, c := range map[string]struct {
		status map[string]any
		want   bool
	}{
		"NoStatus":            {nil, false},
		"ConditionFalse":      {map[string]any{"conditions": []any{resumed}}, false},
		"ConditionTrue":       {map[string]any{"conditions": []any{suspended}}, true},
		"ASuspension":         {map[string]any{"suspensions": []any{map[string]any{"reason": "Billing"}}}, true},
		"NoSuspensions":       {map[string]any{"suspensions": []any{}}, false},
		"SuspensionsNotAList": {map[string]any{"suspensions": "yes"}, true},
		"SuspensionsNull":     {map[string]any{"suspensions": nil}, true},
	} {
		project := &unstructured.Unstructured{Object: map[string]any{}}
		if c.status != nil {
			project.Object["status"] = c.status
		}
		if got := ProjectSuspended(project); got != c.want {
			t.Errorf("%s: suspended %t, want %t", name, got, c.want)
		}
	}
}
