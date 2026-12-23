package commands

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
)

const noAttachmentDNS = "Private DNS: no resolver configuration reported for this attachment."

// dnsSummary is the attachment's private DNS, one line each: what the
// attachment authorizes and, when the device does not have it, the DNS the
// binding asks for and why.
func (network networkDisplay) dnsSummary() []string {
	summary := []string{noAttachmentDNS}
	if lease := network.AttachmentResolver; lease != nil && lease.Host != "" && lease.Suffix != "" {
		summary[0] = fmt.Sprintf("Private DNS: attachment authorizes %s for %s; guest resolver setup is separate.", lease.Host, lease.Suffix)
	}
	if want := network.RequestedResolver; want != nil && want.Host != "" && want.Suffix != "" {
		if lease := network.AttachmentResolver; lease != nil && *lease == *want {
			summary[0] = fmt.Sprintf("Private DNS: attachment authorizes %s for %s, but it is not set up on this device.", want.Host, want.Suffix)
		} else {
			summary = append(summary, fmt.Sprintf("Private DNS requested by the binding, not set up on this device: %s for %s.", want.Host, want.Suffix))
		}
		for _, warning := range network.Warnings {
			summary = append(summary, "Warning: "+warning)
		}
	}
	return summary
}

type resolverDisplay struct {
	Host   string `json:"host"`
	Suffix string `json:"suffix"`
}

type networkDisplay struct {
	AttachmentResolver *resolverDisplay `json:"attachment_resolver"`
	// RequestedResolver is set while the device does not have the private
	// DNS the binding asks for; Warnings then say why.
	RequestedResolver *resolverDisplay `json:"requested_resolver"`
	Warnings          []string         `json:"warnings"`
	Network           string           `json:"network"`
	Gateway           string           `json:"gateway_resource"`
	GatewayLocation   string           `json:"gateway_location"`
	// GatewaySelectedBy says why the join picked the gateway.
	GatewaySelectedBy string   `json:"gateway_selected_by"`
	Connected         *bool    `json:"connected"`
	State             string   `json:"state"`
	Address           string   `json:"assigned_address"`
	Interface         string   `json:"interface_name"`
	Routes            []string `json:"routes"`
	Running           bool     `json:"running"`
	Persistent        bool     `json:"persistent"`
	DesiredAttached   bool     `json:"desired_attached"`
	LastError         string   `json:"last_error"`
	LastErrorStage    string   `json:"last_error_stage"`
}

// connected reports whether the network is attached and its session to the
// gateway is up. A daemon that does not report the session is taken at its
// word that a running attachment is connected.
func (network networkDisplay) connected() bool {
	return network.Running && (network.Connected == nil || *network.Connected)
}

// writeHuman renders the daemon's observed state, never assuming that saved
// intent or a listening port proves that a public URL or remote origin works.
func writeHuman(cmd *cobra.Command, data json.RawMessage) error {
	w := cmd.OutOrStdout()
	var out strings.Builder
	switch cmd.Name() {
	case "health":
		var value struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		if value.Status == "ok" {
			out.WriteString("Connect daemon is reachable.\n")
		} else {
			fmt.Fprintf(&out, "Connect daemon health: %s\n", value.Status)
		}
	case "status", "up", "down", "doctor":
		var value struct {
			Project              string `json:"project"`
			DesiredUp            bool   `json:"desired_up"`
			Running              bool   `json:"running"`
			Enrolled             bool   `json:"enrolled"`
			CredentialConfigured bool   `json:"credential_configured"`
			Authentication       *struct {
				Kind    string `json:"kind"`
				Session string `json:"session"`
			} `json:"authentication"`
			Connector *struct {
				Name      string `json:"name"`
				PublicKey string `json:"public_key"`
			} `json:"connector"`
			Networks       []networkDisplay `json:"networks"`
			LastError      string           `json:"last_error"`
			LastErrorStage string           `json:"last_error_stage"`
			// RustImportError is why the daemon could not import the state
			// of the daemon an earlier release installed.
			RustImportError string `json:"rust_import_error"`
			// Notices are what the daemon could not do although the
			// project works.
			Notices []string `json:"notices"`
		}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		switch {
		case value.LastError != "":
			fmt.Fprintf(&out, "Connect needs attention in project %q.\n", value.Project)
		case value.Running:
			fmt.Fprintf(&out, "Connected to project %q.\n", value.Project)
		case !value.CredentialConfigured:
			fmt.Fprintf(&out, "Connect is not configured for project %q.\n", value.Project)
		case value.DesiredUp:
			fmt.Fprintf(&out, "Connecting to project %q.\n", value.Project)
		default:
			fmt.Fprintf(&out, "Disconnected from project %q.\n", value.Project)
		}
		writeFailure(&out, value.LastErrorStage, value.LastError)
		if value.RustImportError != "" {
			fmt.Fprintf(&out, "The earlier daemon's state was NOT imported: %s.\n", value.RustImportError)
			fmt.Fprintf(&out, "  Projects and networks it held are not restored. Run datumctl connect up --project %q and join them again; a successful up clears this notice.\n", value.Project)
		}
		for _, notice := range value.Notices {
			fmt.Fprintf(&out, "Notice: %s\n", notice)
		}
		if value.Authentication != nil {
			switch value.Authentication.Kind {
			case "oidc":
				fmt.Fprintf(&out, "Authentication: datumctl session %s (user permissions)\n", value.Authentication.Session)
			case "credential_file":
				out.WriteString("Authentication: credential file\n")
			}
		}
		if value.Connector != nil {
			fmt.Fprintf(&out, "Connector: %s\n", value.Connector.Name)
		}
		for _, network := range value.Networks {
			if !network.Running && network.Network != "" {
				fmt.Fprintf(&out, "Saved VPC binding %s: approved, not attached on this device. Join: datumctl connect join %s%s\n", network.Network, shellArg(network.Network), displayProjectFlag(cmd))
				if network.LastError != "" {
					writeFailure(&out, "network", network.LastError)
				}
			}
		}
		if cmd.Name() == "doctor" {
			out.WriteString("Read-only checks; no interface, service, or route was changed. Helper readiness does not prove the gateway is reachable.\n")
		}
		if !value.CredentialConfigured {
			fmt.Fprintf(&out, "\nNext: %s\n", setupCommand(value.Project))
			out.WriteString("Sign in with datumctl login first. Connect uses your user permissions; unattended servers can use --credentials-file PATH.\n")
		} else if !value.DesiredUp && value.LastError == "" {
			fmt.Fprintf(&out, "Resume: %s\n", setupCommand(value.Project))
		}
		for _, network := range value.Networks {
			state := "disconnected"
			switch {
			case network.State == "reconnecting" && network.Running:
				state = "reconnecting"
			case network.State == "reconnecting":
				state = "waiting to reconnect"
			case network.State == "approval_required":
				state = "administrator approval required"
			case network.State == "helper_unavailable":
				state = "network helper not running or out of date"
			case !network.Running && network.State == "inactive":
				state = "approved, not attached locally"
			case !network.Running && network.LastError != "":
				state = "failed"
			case network.connected():
				state = "connected"
			}
			interfaceName := network.Interface
			if !network.Running {
				interfaceName = "no active interface"
			}
			lifetime := "ephemeral attachment"
			if network.Persistent {
				lifetime = "persistent managed attachment"
			}
			address := ""
			if network.Address != "" {
				address = ", " + network.Address
			}
			fmt.Fprintf(&out, "Network %s: %s%s on %s (%s).\n", network.Network, state, address, interfaceName, lifetime)
			switch network.State {
			case "approval_required":
				fmt.Fprintf(&out, "  To approve it, run on this device: datumctl connect join %s\n", network.Network)
			case "helper_unavailable":
				fmt.Fprintf(&out, "  To install or upgrade the helper, run on this device: datumctl connect join %s\n", network.Network)
			}
			if network.Gateway != "" {
				fmt.Fprintf(&out, "  VPC gateway: %s\n", network.gatewaySummary())
			}
			if len(network.Routes) > 0 {
				fmt.Fprintf(&out, "  Routes: %s\n", strings.Join(network.Routes, ", "))
			}
			if network.Running {
				for _, line := range network.dnsSummary() {
					fmt.Fprintf(&out, "  %s\n", line)
				}
			}
			stage := "connect_ip"
			if network.LastErrorStage != "" {
				stage = network.LastErrorStage
			}
			writeFailure(&out, stage, network.LastError)
		}
		if value.Running && len(value.Networks) == 0 {
			out.WriteString("No networks joined.\n")
		}
		if cmd.Name() == "status" {
			fmt.Fprintf(&out, "\nFor transport diagnostics: datumctl connect status --project %q --output json\n", value.Project)
		}
	case "join":
		var network networkDisplay
		if err := json.Unmarshal(data, &network); err != nil {
			return err
		}
		if !network.Running {
			return fmt.Errorf("network attachment is not running; inspect datumctl connect status%s", displayProjectFlag(cmd))
		}
		if network.State == "reconnecting" {
			fmt.Fprintf(&out, "Reconnecting to %s; the approved routes remain installed.\n", network.Network)
		} else if !network.connected() {
			fmt.Fprintf(&out, "The VPC binding for %s is approved, but this device is not forwarding traffic.\n", network.Network)
		} else {
			fmt.Fprintf(&out, "Connected to %s.\n", network.Network)
		}
		if network.Gateway != "" && (network.GatewayLocation != "" || network.GatewaySelectedBy != "") {
			fmt.Fprintf(&out, "VPC gateway: %s.\n", network.gatewaySummary())
		}
		for _, line := range network.dnsSummary() {
			fmt.Fprintln(&out, line)
		}
		if len(network.Routes) > 0 {
			if len(network.Routes) == 1 {
				fmt.Fprintf(&out, "Route: %s\n", network.Routes[0])
			} else {
				out.WriteString("Routes:\n")
				for _, route := range network.Routes {
					fmt.Fprintf(&out, "  - %s\n", route)
				}
			}
		}
		fmt.Fprintf(&out, "Leave: datumctl connect leave %s%s\n", shellArg(network.Network), displayProjectFlag(cmd))
	case "leave":
		var value struct {
			Network           string `json:"network"`
			Left              bool   `json:"left"`
			BindingRemoved    bool   `json:"control_plane_binding_removed"`
			BindingNotRemoved string `json:"control_plane_binding_not_removed_reason"`
			// BindingKept means a plain leave left the binding in place.
			BindingKept bool `json:"control_plane_binding_kept"`
		}
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		if !value.Left {
			return fmt.Errorf("daemon did not confirm network removal")
		}
		fmt.Fprintf(&out, "Left %s; local attachment removed.\n", value.Network)
		switch {
		case value.BindingRemoved:
			// A gateway authorizes a Connector only while it has a binding
			// for the network, so removing it revokes the device's access
			// through that gateway. Other networks keep theirs.
			fmt.Fprintf(&out, "ConnectNetworkBinding removed: this Connector no longer gets connection details or private DNS for %s from it.\n", value.Network)
			fmt.Fprintf(&out, "This device's access through the gateway for %s is revoked on the controller's next sweep. Its access to other networks is not affected.\n", value.Network)
			fmt.Fprintf(&out, "To revoke this device on every gateway and network in the project at once, an administrator deletes its Connector: datumctl delete connectors.connect.datumapis.com NAME%s (datumctl connect status shows NAME).\n", displayProjectFlag(cmd))
		case value.BindingNotRemoved != "":
			out.WriteString("ConnectNetworkBinding NOT removed.\n")
		case value.BindingKept:
			// A plain leave keeps the binding on purpose: deleting it could
			// disconnect other Connectors. Say what it still grants.
			fmt.Fprintf(&out, "ConnectNetworkBinding kept: the control plane still grants this Connector its address and gateway access for %s.\n", value.Network)
			fmt.Fprintf(&out, "To remove it: datumctl connect leave %s --remove-binding%s\n", shellArg(value.Network), displayProjectFlag(cmd))
		}
	default:
		return fmt.Errorf("human output is not available for %s; use --output json or --output yaml", cmd.Name())
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func displayProjectFlag(cmd *cobra.Command) string {
	project, _ := cmd.Flags().GetString("project")
	if project == "" {
		return ""
	}
	return fmt.Sprintf(" --project %q", project)
}

func writeFailure(w io.Writer, stage, failure string) {
	if failure == "" {
		return
	}
	if stage == "" {
		fmt.Fprintf(w, "Last error: %s\n", failure)
	} else {
		fmt.Fprintf(w, "Last error (%s): %s\n", stage, failure)
	}
}

// POSIX shell quoting for copyable commands; resource names normally need none.
func shellArg(value string) string {
	if value != "" && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._:", r))
	}) == -1 {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

// gatewaySelectedBy words the daemon's gateway_selected_by values. A value
// this plugin does not know is not shown.
var gatewaySelectedBy = map[string]string{
	"binding": "from the existing binding",
	"flag":    "chosen with --gateway",
	"saved":   "chosen on an earlier join",
	"only":    "the project's only gateway",
	"default": "project default",
	"created": "created by this join",
}

// gatewaySummary is the gateway's name, followed by its location and why the
// join picked it when the daemon reported them.
func (n networkDisplay) gatewaySummary() string {
	var details []string
	if n.GatewayLocation != "" {
		details = append(details, n.GatewayLocation)
	}
	if why := gatewaySelectedBy[n.GatewaySelectedBy]; why != "" {
		details = append(details, why)
	}
	if len(details) == 0 {
		return n.Gateway
	}
	return fmt.Sprintf("%s (%s)", n.Gateway, strings.Join(details, ", "))
}
