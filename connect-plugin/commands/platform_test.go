package commands

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestUnsupportedPlatform(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		if err := UnsupportedPlatform(goos); err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
	}
	err := UnsupportedPlatform("windows")
	if err == nil || !strings.HasPrefix(err.Error(), "Connect does not support Windows yet") {
		t.Fatalf("windows: %v", err)
	}
	err = UnsupportedPlatform("freebsd")
	if err == nil || !strings.Contains(err.Error(), "does not support freebsd yet") {
		t.Fatalf("freebsd: %v", err)
	}
}

// platformRoot builds the plugin root the way main does, with a version
// command standing in for the real one.
func platformRoot(goos string, t *testing.T) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	previous := platform
	platform = goos
	t.Cleanup(func() { platform = previous })
	root := &cobra.Command{Use: "connect", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("output", "table", "")
	root.PersistentFlags().String("project", "demo", "")
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.AddCommand(&cobra.Command{Use: "version", RunE: func(cmd *cobra.Command, _ []string) error {
		cmd.Println("version ok")
		return nil
	}})
	Add(root)
	return root, &out
}

// runnable lists the path of every command that runs something, so the
// test covers commands added later too.
func runnable(cmd *cobra.Command, path []string) [][]string {
	var found [][]string
	for _, child := range cmd.Commands() {
		if child.Name() == "help" || child.Name() == "completion" {
			continue
		}
		childPath := append(append([]string{}, path...), child.Name())
		if child.Runnable() {
			found = append(found, childPath)
		}
		found = append(found, runnable(child, childPath)...)
	}
	return found
}

func TestWindowsRefusesEveryDaemonCommand(t *testing.T) {
	root, _ := platformRoot("windows", t)
	paths := runnable(root, nil)
	if len(paths) < 5 {
		t.Fatalf("found only %v", paths)
	}
	for _, path := range paths {
		if path[0] == "version" {
			continue
		}
		t.Run(strings.Join(path, " "), func(t *testing.T) {
			root, _ := platformRoot("windows", t)
			// Arguments that pass every argument check, so the refusal
			// comes from the platform gate and nothing after it.
			root.SetArgs(append(path, "a", "b"))
			for _, c := range allCommands(root) {
				c.Args = cobra.ArbitraryArgs
			}
			err := root.Execute()
			if err == nil || !strings.HasPrefix(err.Error(), "Connect does not support Windows yet") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func allCommands(cmd *cobra.Command) []*cobra.Command {
	found := []*cobra.Command{cmd}
	for _, child := range cmd.Commands() {
		found = append(found, allCommands(child)...)
	}
	return found
}

func TestWindowsKeepsHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{}, {"--help"}, {"help"}, {"help", "up"}, {"up", "--help"}, {"version"}, {"completion", "bash"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			root, out := platformRoot("windows", t)
			root.SetArgs(args)
			if err := root.Execute(); err != nil {
				t.Fatalf("error = %v", err)
			}
			if out.Len() == 0 {
				t.Fatal("no output")
			}
		})
	}
}

func TestPlatformGateExempt(t *testing.T) {
	root, _ := platformRoot("windows", t)
	for _, tc := range []struct {
		args   []string
		exempt bool
	}{
		{nil, true},
		{[]string{"version"}, true},
		{[]string{"up"}, false},
		{[]string{"status"}, false},
		{[]string{"daemon", "install"}, false},
	} {
		cmd, _, err := root.Find(tc.args)
		if err != nil {
			t.Fatal(err)
		}
		if got := platformGateExempt(cmd); got != tc.exempt {
			t.Fatalf("%v exempt = %v", tc.args, got)
		}
	}
}

func TestSupportedPlatformsPassTheGate(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		root, _ := platformRoot(goos, t)
		root.SetArgs([]string{"status", "--output", "typo"})
		// The output check runs right after the platform gate, so its error
		// shows the gate let the command through.
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), "unsupported output format") {
			t.Fatalf("%s: %v", goos, err)
		}
	}
}
