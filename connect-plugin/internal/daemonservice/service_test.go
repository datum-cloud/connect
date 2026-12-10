package daemonservice

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/kardianos/service"
)

func TestWaitReady(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/health" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	if err := waitReady(context.Background(), srv.URL, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestWaitReadyDoesNotAcceptUnhealthyOrHang(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"status":"starting"}`)) }))
	defer srv.Close()
	started := time.Now()
	if err := waitReady(context.Background(), srv.URL, 30*time.Millisecond); err == nil {
		t.Fatal("unhealthy daemon considered ready")
	}
	if time.Since(started) > time.Second {
		t.Fatal("readiness timeout exceeded")
	}
}

func TestLaunchdJobRunningUsesStructuredPrintOutput(t *testing.T) {
	if !launchdJobRunning(`state = running
pid = 35177
`) {
		t.Fatal("launchd process with a PID was not recognized as running")
	}
	for _, output := range []string{"state = waiting", "service not found", "pid = 0"} {
		if launchdJobRunning(output) {
			t.Fatalf("launchd output %q was recognized as running", output)
		}
	}
}

func TestDaemonAPIHealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/health" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	if !daemonAPIHealthy(context.Background(), srv.URL) {
		t.Fatal("healthy daemon API was reported unreachable")
	}
}

func TestRunServiceActionTimesOut(t *testing.T) {
	blocked := make(chan struct{})
	err := runServiceAction(context.Background(), nil, func(service.Service) error {
		<-blocked
		return nil
	}, 10*time.Millisecond)
	close(blocked)
	if err == nil {
		t.Fatal("blocked service action did not time out")
	}
}

func TestServiceConfigIsExplicitAndScoped(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "datum-connectd")
	if err := os.WriteFile(exe, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := makeService(false, exe, 47781, "/private/credentials.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyConfig(cfg, false); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Option["UserService"]; got != true {
		t.Fatalf("UserService = %#v", got)
	}
	if !argumentPair(cfg.Arguments, "--credentials-file", "/private/credentials.json") {
		t.Fatalf("args = %#v", cfg.Arguments)
	}
	if cfg.Arguments[4] != "--log-file" || cfg.Arguments[5] != filepath.Join(serviceStateDir(false), "daemon.log") {
		t.Fatalf("log args = %#v", cfg.Arguments)
	}
	if runtime.GOOS == "linux" && len(cfg.Dependencies) == 0 {
		t.Fatal("systemd config lacks network dependency")
	}
}

func argumentPair(arguments []string, name, value string) bool {
	for index := 0; index+1 < len(arguments); index++ {
		if arguments[index] == name && arguments[index+1] == value {
			return true
		}
	}
	return false
}

// helperTestService records the calls made to a service and fails the one
// named by fail.
type helperTestService struct {
	service.Service
	events    []string
	fail      string
	status    service.Status
	statusErr error
}

func (s *helperTestService) Status() (service.Status, error) {
	s.events = append(s.events, "status")
	return s.status, s.statusErr
}

func (s *helperTestService) call(event string) error {
	s.events = append(s.events, event)
	if s.fail == event {
		return errors.New("failed " + event)
	}
	return nil
}
func (s *helperTestService) Start() error     { return s.call("start") }
func (s *helperTestService) Stop() error      { return s.call("stop") }
func (s *helperTestService) Install() error   { return s.call("install") }
func (s *helperTestService) Uninstall() error { return s.call("uninstall") }

func TestUninstallStopsTheDaemonFirst(t *testing.T) {
	for _, tt := range []struct {
		name      string
		svc       *helperTestService
		want      []string
		wantError bool
	}{
		{"running", &helperTestService{status: service.StatusRunning}, []string{"status", "stop", "uninstall"}, false},
		{"stopped", &helperTestService{status: service.StatusStopped}, []string{"status", "uninstall"}, false},
		{"failed state", &helperTestService{statusErr: errors.New("service in failed state"), fail: "stop"}, []string{"status", "stop", "uninstall"}, false},
		{"not installed", &helperTestService{statusErr: service.ErrNotInstalled}, []string{"status"}, true},
		{"stop refused", &helperTestService{status: service.StatusRunning, fail: "stop"}, []string{"status", "stop"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := stopAndUninstall(tt.svc)
			if (err != nil) != tt.wantError || !slices.Equal(tt.svc.events, tt.want) {
				t.Errorf("stopAndUninstall = %v, events %q; want %q", err, tt.svc.events, tt.want)
			}
		})
	}
}
