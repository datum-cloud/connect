package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestHelpExplainsScopeAndPreviewLimitations(t *testing.T) {
	for _, tt := range []struct {
		cmd  *cobra.Command
		want []string
	}{
		{newUp(&options{}), []string{"Private refresh credentials stay with datumctl", "--credentials-file", "--auth oidc", "same named session"}},
		{newJoin(&options{}), []string{"administrator approval", "reconnect when the daemon", "never covered by the policy", "Scripts never prompt or elevate", "--gateway", "--gateway-location", "gateway quota", "does not delete it", "datumctl delete connectgateway NAME", "run the same command again"}},
		{newLeave(&options{}), []string{"deletes nothing in the project", "forgets that the network should reconnect"}},
	} {
		t.Run(tt.cmd.Name(), func(t *testing.T) {
			var out bytes.Buffer
			tt.cmd.SetOut(&out)
			tt.cmd.SetArgs([]string{"--help"})
			if err := tt.cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("help missing %q: %s", want, out.String())
				}
			}
		})
	}
}

// The daemon shares no services, opens no forwards and has no direct
// peers, so no help sends anybody to serve, dial, ping or --peer.
func TestHelpNamesNoRemovedCommand(t *testing.T) {
	root := &cobra.Command{Use: "connect"}
	root.PersistentFlags().String("project", "", "")
	root.PersistentFlags().String("output", "table", "")
	Add(root)
	var commands []*cobra.Command
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		commands = append(commands, cmd)
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(root)
	for _, cmd := range commands {
		var flags strings.Builder
		cmd.LocalFlags().VisitAll(func(flag *pflag.Flag) { flags.WriteString(" --" + flag.Name + " " + flag.Usage) })
		text := cmd.Use + " " + cmd.Short + " " + cmd.Long + " " + cmd.Example + flags.String()
		for _, stale := range []string{"connect serve", "connect dial", "connect ping", "hangup", "unserve", "serve and dial", "--peer", "services and forwards", "local forwards", "LocalSystem", "--local-ip-config", "--token-file \"C:"} {
			if strings.Contains(text, stale) {
				t.Errorf("%s help names %q:\n%s", cmd.CommandPath(), stale, text)
			}
		}
	}
	for _, removed := range []string{"serve", "unserve", "dial", "hangup", "ping"} {
		if cmd, _, err := root.Find([]string{removed}); err == nil && cmd != root {
			t.Errorf("command %q remains", removed)
		}
	}
}
