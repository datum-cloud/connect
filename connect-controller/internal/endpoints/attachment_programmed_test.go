package endpoints

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestProgrammedAttachmentAcceptsUnsetGeneration(t *testing.T) {
	condition := func(status string, generation any) map[string]any {
		entry := map[string]any{"type": "Programmed", "status": status}
		if generation != nil {
			entry["observedGeneration"] = generation
		}
		return entry
	}
	ready := map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}
	for name, scenario := range map[string]struct {
		generation int64
		conditions []any
		want       bool
	}{
		"unset generation":       {1, []any{ready, condition("True", nil)}, true},
		"zero generation":        {1, []any{ready, condition("True", int64(0))}, true},
		"current generation":     {1, []any{ready, condition("True", int64(1))}, true},
		"stale generation":       {2, []any{ready, condition("True", int64(1))}, false},
		"not programmed":         {1, []any{ready, condition("False", nil)}, false},
		"missing condition":      {1, []any{ready}, false},
		"duplicate condition":    {1, []any{condition("True", nil), condition("True", nil)}, false},
		"malformed generation":   {1, []any{condition("True", "1")}, false},
		"unpersisted attachment": {0, []any{condition("True", nil)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			attachment := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"conditions": scenario.conditions}}}
			attachment.SetGeneration(scenario.generation)
			if got := programmedAttachment(attachment); got != scenario.want {
				t.Fatalf("programmedAttachment() = %v, want %v", got, scenario.want)
			}
		})
	}
}

func TestServingBackendStillRequiresCurrentReady(t *testing.T) {
	attachment := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"conditions": []any{
		map[string]any{"type": "Ready", "status": "True"},
		map[string]any{"type": "Programmed", "status": "True"},
	}}}}
	attachment.SetGeneration(1)
	if currentConditions(attachment, "Ready") {
		t.Fatal("Ready without an observed generation was accepted")
	}
}
