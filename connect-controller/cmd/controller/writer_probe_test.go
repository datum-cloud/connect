package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type reviewTransport func(*http.Request) (*http.Response, error)

func (transport reviewTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func TestWriterProbe(t *testing.T) {
	for _, tc := range []struct {
		name     string
		step     int
		from, to string
		status   int
	}{
		{"valid", 3, "", "", 201},
		{"duplicate decision", 2, `"allowed":false`, `"allowed":true,"allowed":false`, 201},
		{"wrong user", 0, writerName, "other", 201}, {"wrong UID", 0, writerUID, "other", 201}, {"extra group", 0, `"system:authenticated"`, `"system:authenticated","system:masters"`, 201},
		{"provider not allowed", 1, `"allowed":true`, `"allowed":false`, 201}, {"contradiction", 1, `"allowed":true`, `"allowed":true,"denied":true`, 201},
		{"customer allowed", 2, `"allowed":false,"denied":true`, `"allowed":true`, 201}, {"customer no opinion", 2, `"denied":true`, `"denied":false`, 201},
		{"missing decision", 2, `"allowed":false,`, "", 201}, {"null decision", 2, `"allowed":false`, `"allowed":null`, 201},
		{"evaluation error", 2, `"denied":true`, `"denied":true,"evaluationError":"private detail"`, 201}, {"wrong kind", 2, "SelfSubjectAccessReview", "Status", 201},
		{"wrong resource", 2, "connectendpoints", "secrets", 201}, {"malformed", 2, `"denied":true`, `broken`, 201}, {"forbidden review", 2, "", "", 403}, {"redirect", 2, "", "", 307},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := writerProbeClient(reviewTransport(func(req *http.Request) (*http.Response, error) {
				step := calls
				calls++
				if step > 2 {
					t.Fatal("extra request")
				}
				base := providerURL
				if step == 2 {
					base = customerURL
				}
				apiVersion, kind, path := "authorization.k8s.io/v1", "SelfSubjectAccessReview", "selfsubjectaccessreviews"
				if step == 0 {
					apiVersion, kind, path = "authentication.k8s.io/v1", "SelfSubjectReview", "selfsubjectreviews"
				}
				if req.URL.String() != base+"/apis/"+apiVersion+"/"+path || req.Method != "POST" || req.Header.Get("Authorization") != "" {
					t.Fatal("unexpected review request")
				}
				var review map[string]any
				if err := json.NewDecoder(req.Body).Decode(&review); err != nil {
					t.Fatal(err)
				}
				if review["apiVersion"] != apiVersion || review["kind"] != kind {
					t.Fatal("wrong review type")
				}
				status := `{"userInfo":{"username":"` + writerName + `","uid":"` + writerUID + `","groups":["system:authenticated"]}}`
				if step != 0 {
					if !reflect.DeepEqual(review["spec"], map[string]any{"resourceAttributes": map[string]any{"group": "connect.datumapis.com", "version": "v1alpha1", "resource": "connectendpoints", "verb": "create", "namespace": "default"}}) {
						t.Fatal("unexpected review scope")
					}
					status = `{"allowed":true}`
					if step == 2 {
						status = `{"allowed":false,"denied":true}`
					}
				}
				review["status"] = json.RawMessage(status)
				encoded, err := json.Marshal(review)
				if err != nil {
					t.Fatal(err)
				}
				body := string(encoded)
				code := 201
				if step == tc.step {
					body = strings.Replace(body, tc.from, tc.to, 1)
					code = tc.status
				}
				header := http.Header{}
				if code == http.StatusTemporaryRedirect {
					header.Set("Location", "https://redirect.invalid/review")
				}
				return &http.Response{StatusCode: code, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
			}))
			err := checkWriterReviews(context.Background(), client)
			if tc.step == 3 {
				if err != nil || calls != 3 {
					t.Fatalf("valid reviews: %v (%d calls)", err, calls)
				}
			} else if err == nil || calls != tc.step+1 || strings.Contains(err.Error(), "private detail") {
				t.Fatalf("did not fail closed at step %d", tc.step)
			}
		})
	}
}
