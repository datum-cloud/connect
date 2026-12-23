package commands

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestHumanOutput(t *testing.T) {
	for _, tt := range []struct {
		name, command, data string
		contains, absent    []string
	}{
		{"health", "health", `{"status":"ok"}`, []string{"daemon is reachable"}, []string{"{", "connected to project"}},
		{"gateway with authorized resolver", "join", `{"mode":"gateway","running":true,"attachment_resolver":{"host":"fd53::53/128","suffix":"vpc.test"}}`, []string{"attachment authorizes fd53::53/128 for vpc.test; guest resolver setup is separate"}, []string{noAttachmentDNS}},
		{"gateway with a requested resolver it does not have", "join", `{"mode":"gateway","running":true,"attachment_resolver":{"host":"fd53::53/128","suffix":"old.test"},"requested_resolver":{"host":"fd53::53/128","suffix":"new.test"},"warnings":["private DNS for new.test is not set up"]}`, []string{"attachment authorizes fd53::53/128 for old.test", "requested by the binding, not set up on this device: fd53::53/128 for new.test", "Warning: private DNS for new.test is not set up"}, []string{noAttachmentDNS}},
		{"gateway with authorized DNS it could not set up", "join", `{"mode":"gateway","running":true,"attachment_resolver":{"host":"fd53::53/128","suffix":"vpc.test"},"requested_resolver":{"host":"fd53::53/128","suffix":"vpc.test"},"warnings":["resolvectl failed"]}`, []string{"authorizes fd53::53/128 for vpc.test, but it is not set up on this device.", "Warning: resolvectl failed"}, []string{"requested by the binding", "guest resolver setup is separate"}},
		{"gateway without DNS", "join", `{"mode":"gateway","network":"blue","running":true,"connected":true,"routes":["fd20:db8:27::/48"]}`, []string{"Connected to blue", "Private DNS: no resolver configuration reported for this attachment."}, nil},
		{"two gateways without DNS", "status", `{"project":"test","running":true,"credential_configured":true,"networks":[{"mode":"gateway","network":"blue","running":true},{"mode":"gateway","network":"red","running":true}]}`, []string{"Network blue:", "Network red:", "Private DNS: no resolver configuration reported for this attachment."}, []string{"fd53::53", "datum.internal"}},
		{"new project", "status", `{"project":"demo","credential_configured":false}`, []string{"not configured", `up --project "demo"`, "datumctl login"}, []string{"/v1/up"}},
		{"notice from the daemon", "status", `{"project":"demo","running":true,"credential_configured":true,"notices":["The token endpoint of the credentials file was not saved: disk full. The daemon tries again every minute."]}`, []string{"Connected", "Notice: The token endpoint of the credentials file was not saved: disk full. The daemon tries again every minute.\n"}, nil},
		{"failed import of the earlier daemon", "status", `{"project":"demo","credential_configured":false,"rust_import_error":"the Rust daemon's state.json cannot be read"}`, []string{"not configured", "earlier daemon's state was NOT imported: the Rust daemon's state.json cannot be read.", `Run datumctl connect up --project "demo" and join them again`}, nil},
		{"no import failure", "status", `{"project":"demo","running":true,"credential_configured":true}`, []string{"Connected"}, []string{"imported"}},
		{"down", "down", `{"project":"demo","credential_configured":true,"desired_up":false}`, []string{"Disconnected", `up --project "demo"`}, nil},
		{"running", "up", `{"project":"demo","running":true,"credential_configured":true,"connector":{"name":"device-a"}}`, []string{"Connected", "Connector: device-a", "No networks joined"}, nil},
		{"oidc authentication", "status", `{"project":"demo","running":true,"credential_configured":true,"authentication":{"kind":"oidc","session":"personal"}}`, []string{"Authentication: datumctl session personal (user permissions)"}, nil},
		{"file authentication", "status", `{"project":"demo","running":true,"credential_configured":true,"authentication":{"kind":"credential_file"}}`, []string{"Authentication: credential file"}, nil},
		{"retained error", "status", `{"project":"demo","credential_configured":true,"desired_up":true,"last_error":"authorization unavailable","last_error_stage":"renew"}`, []string{"needs attention", "renew", "authorization unavailable"}, nil},
		{"join", "join", `{"network":"vpc","assigned_address":"192.0.2.2/32","interface_name":"dcip0","routes":["10.78.0.0/24"],"running":true}`, []string{"Connected to vpc", "Route: 10.78.0.0/24", "Leave: datumctl connect leave vpc"}, []string{"192.0.2.2/32", "Ephemeral"}},
		{"IPv6 join", "join", `{"network":"vpc6","assigned_address":"2001:db8:20::2/128","interface_name":"dcip6","routes":["2001:db8:30::/64"],"running":true}`, []string{"Connected to vpc6", "Route: 2001:db8:30::/64", "Leave: datumctl connect leave vpc6"}, []string{"2001:db8:20::2/128", "dcip6"}},
		{"IPv6 network status", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc6","mode":"gateway","gateway_resource":"vpc6-iad","gateway_location":"IAD","assigned_address":"2001:db8:20::2/128","interface_name":"dcip6","routes":["2001:db8:30::/64"],"running":true}]}`, []string{"Network vpc6: connected", "VPC gateway: vpc6-iad (IAD)", "2001:db8:20::2/128", "2001:db8:30::/64"}, nil},
		{"status with the project's default gateway", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc6","mode":"gateway","gateway_resource":"vpc6-iad","gateway_location":"IAD","gateway_selected_by":"default","running":true}]}`, []string{"VPC gateway: vpc6-iad (IAD, project default)"}, nil},
		{"join through the project's default gateway", "join", `{"network":"vpc6","gateway_resource":"vpc6-iad","gateway_selected_by":"default","running":true,"connected":true}`, []string{"VPC gateway: vpc6-iad (project default)."}, nil},
		{"unknown gateway reason is not shown", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc6","mode":"gateway","gateway_resource":"vpc6-iad","gateway_selected_by":"later","running":true}]}`, []string{"VPC gateway: vpc6-iad\n"}, []string{"later"}},
		{"gateway reconnecting status", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc6","mode":"gateway","state":"reconnecting","connected":false,"assigned_address":"2001:db8:20::2/128","interface_name":"dcip6","routes":["2001:db8:30::/64"],"running":true,"last_error":"peer timed out"}]}`, []string{"Network vpc6: reconnecting", "peer timed out"}, []string{"Network vpc6: connected"}},
		{"gateway approved but not attached status", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc6","mode":"gateway","state":"inactive","connected":false,"assigned_address":"2001:db8:20::2/128","interface_name":"","routes":["2001:db8:30::/64"],"running":false}]}`, []string{"approved, not attached locally"}, []string{"Network vpc6: connected"}},
		{"leave", "leave", `{"network":"vpc","left":true}`, []string{"Left vpc", "attachment removed"}, nil},
		{"network status", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc","assigned_address":"192.0.2.2/32","interface_name":"dcip0","routes":["10.78.0.0/24"],"running":true}]}`, []string{"Network vpc: connected", "ephemeral attachment"}, []string{"No networks joined"}},
		{"failed network status", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc","assigned_address":"192.0.2.2/32","interface_name":"dcip0","routes":["10.78.0.0/24"],"running":false,"last_error":"gateway closed"}]}`, []string{"Network vpc: failed", "no active interface", "Last error (connect_ip): gateway closed"}, nil},
		{"services and dials of an earlier daemon are not shown", "status", `{"project":"demo","credential_configured":true,"running":true,"services":[{"id":"s1","endpoint":"localhost:22"}],"dials":[{"bind":2222}]}`, []string{"Connected", "No networks joined"}, []string{"s1", "localhost:22", "2222", "Services", "Local ports"}},
		{"persistent network approval", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc","mode":"gateway","persistent":true,"desired_attached":true,"state":"approval_required","last_error":"exact routes are not approved","running":false}]}`, []string{"administrator approval required", "persistent managed attachment", "exact routes are not approved", "run on this device: datumctl connect join vpc"}, []string{"ephemeral attachment"}},
		{"network helper down", "up", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc","desired_attached":true,"state":"helper_unavailable","last_error":"helper: cannot reach the network helper","running":true}]}`, []string{"network helper not running or out of date", "To install or upgrade the helper, run on this device: datumctl connect join vpc"}, []string{"administrator approval required"}},
		{"network blocked on the helper", "status", `{"project":"demo","credential_configured":true,"running":true,"networks":[{"network":"vpc","mode":"gateway","desired_attached":true,"state":"helper_unavailable","last_error":"helper: cannot reach the network helper","last_error_stage":"helper","last_transport_error":"stale handshake failure","running":true,"interface_name":"dc0123456789"}]}`, []string{"out of date on dc0123456789 (", "Last error (helper): helper: cannot reach the network helper"}, []string{"date,  on", "Routes:", "stale handshake failure", "(connect_ip)"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			cmd := &cobra.Command{Use: tt.command}
			cmd.SetOut(&out)
			if err := writeHuman(cmd, json.RawMessage(tt.data)); err != nil {
				t.Fatal(err)
			}
			for _, s := range tt.contains {
				if !strings.Contains(out.String(), s) {
					t.Errorf("output lacks %q: %s", s, out.String())
				}
			}
			for _, s := range tt.absent {
				if strings.Contains(out.String(), s) {
					t.Errorf("output contains %q: %s", s, out.String())
				}
			}
		})
	}
}

func TestHumanCleanupPreservesProject(t *testing.T) {
	var out bytes.Buffer
	cmd := &cobra.Command{Use: "leave"}
	cmd.SetOut(&out)
	cmd.Flags().String("project", "different-project", "")
	if err := writeHuman(cmd, json.RawMessage(`{"network":"vpc","left":true,"control_plane_binding_kept":true}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `leave vpc --remove-binding --project "different-project"`) {
		t.Fatal(out.String())
	}
}

func TestStatusJSONKeepsMachineReadableIdentifiers(t *testing.T) {
	var out bytes.Buffer
	cmd := &cobra.Command{Use: "status"}
	cmd.SetOut(&out)
	cmd.Flags().String("output", "json", "")
	data := json.RawMessage(`{"project":"demo","connector":{"name":"device-a"},"networks":[{"network":"vpc","binding_name":"vpc-abc"}]}`)
	if err := writeJSON(cmd, data); err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("changed JSON: %s", out.String())
	}
}

func TestHumanOutputDoesNotConfirmUnconfirmedDeletion(t *testing.T) {
	if err := writeHuman(&cobra.Command{Use: "leave"}, json.RawMessage(`{"left":false}`)); err == nil {
		t.Fatal("leave reported success")
	}
}
