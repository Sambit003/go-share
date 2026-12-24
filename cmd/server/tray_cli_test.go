package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/mesh"
)

func TestTrayControllerEventLoopAndActions(t *testing.T) {
	var (
		mu          sync.Mutex
		pushedClip  string
		openedURL   string
		localClip   = "copied-from-desktop"
		writtenClip string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/mesh/self":
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID: "node-tray-1",
				Name:   "Desktop",
				URLs:   []string{"https://192.168.0.129:8443"},
			})
		case "/api/v1/clipboard":
			var in struct {
				Text   string `json:"text"`
				Gossip bool   `json:"gossip"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			pushedClip = in.Text
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"clip-1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	evR, evW := io.Pipe()
	var hostIn, out, errOut bytes.Buffer

	ctrl := newTrayController(trayDeps{
		serverURL:    srv.URL,
		cliOpts:      meshCLIOptions{token: "test-jwt"},
		autoStart:    false,
		pollInterval: 10 * time.Second,
		httpClient:   srv.Client(),
		clipboard: osClipboardAdapter{
			read: func(context.Context) (string, error) {
				return localClip, nil
			},
			write: func(_ context.Context, text string) error {
				mu.Lock()
				writtenClip = text
				mu.Unlock()
				return nil
			},
		},
		openURL: func(u string) error {
			mu.Lock()
			openedURL = u
			mu.Unlock()
			return nil
		},
	}, &hostIn, &out, &errOut)

	done := make(chan error, 1)
	go func() {
		done <- ctrl.Run(t.Context(), evR)
	}()

	_, _ = io.WriteString(evW, "open\npaste_broadcast\ncopy_trust_url\nquit\n")
	_ = evW.Close()

	if err := <-done; err != nil {
		t.Fatalf("tray controller Run error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if openedURL != srv.URL {
		t.Fatalf("expected openURL=%q, got %q", srv.URL, openedURL)
	}
	if pushedClip != "copied-from-desktop" {
		t.Fatalf("expected clipboard broadcast=%q, got %q", localClip, pushedClip)
	}
	if writtenClip != "http://192.168.0.129:8080/trust" {
		t.Fatalf("expected copied trust URL, got %q", writtenClip)
	}
	hostLog := hostIn.String()
	if !strings.Contains(hostLog, "STATUS|running|") || !strings.Contains(hostLog, "EXIT") {
		t.Fatalf("unexpected tray host protocol log:\n%s", hostLog)
	}
}

func TestTrayAutostartInstallAndUninstall(t *testing.T) {
	for _, goos := range []string{"windows", "linux", "darwin"} {
		dir := t.TempDir()
		p, err := installTrayAutostart(goos, dir, "/usr/local/bin/go-share", "/etc/go-share.env")
		if err != nil {
			t.Fatalf("installTrayAutostart(%s): %v", goos, err)
		}
		raw, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(raw), "tray") {
			t.Fatalf("unexpected autostart entry for %s: err=%v content=%q", goos, err, raw)
		}
		if _, err := uninstallTrayAutostart(goos, dir); err != nil {
			t.Fatalf("uninstallTrayAutostart(%s): %v", goos, err)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected autostart file removed for %s", goos)
		}
	}
}

func TestResolveLinuxTrayPythonPrefersSystemWithAppIndicator(t *testing.T) {
	t.Run("skips homebrew python without gi and picks system python", func(t *testing.T) {
		candidates := []string{
			"/home/linuxbrew/.linuxbrew/bin/python3",
			"/usr/bin/python3",
		}
		got, err := resolveLinuxTrayPythonWith(candidates, func(bin string) linuxPythonCaps {
			if bin == "/usr/bin/python3" {
				return linuxPythonCaps{hasGTK: true, hasAppIndicator: true}
			}
			return linuxPythonCaps{}
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "/usr/bin/python3" {
			t.Fatalf("expected /usr/bin/python3, got %q", got)
		}
	})

	t.Run("prefers interpreter with AppIndicator over GTK-only", func(t *testing.T) {
		candidates := []string{"/opt/custom/python3", "/usr/bin/python3"}
		got, err := resolveLinuxTrayPythonWith(candidates, func(bin string) linuxPythonCaps {
			switch bin {
			case "/opt/custom/python3":
				return linuxPythonCaps{hasGTK: true}
			case "/usr/bin/python3":
				return linuxPythonCaps{hasGTK: true, hasAppIndicator: true}
			default:
				return linuxPythonCaps{}
			}
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "/usr/bin/python3" {
			t.Fatalf("expected AppIndicator-capable /usr/bin/python3, got %q", got)
		}
	})

	t.Run("returns actionable error when no python has PyGObject", func(t *testing.T) {
		_, err := resolveLinuxTrayPythonWith([]string{"/home/linuxbrew/.linuxbrew/bin/python3"}, func(string) linuxPythonCaps {
			return linuxPythonCaps{}
		})
		if err == nil {
			t.Fatal("expected error when no python has gi/Gtk")
		}
		if !strings.Contains(err.Error(), "python3-gi") {
			t.Fatalf("expected actionable python3-gi hint, got: %v", err)
		}
	})
}

func TestFormatTrayHostExitErrorSurfacesCrashAndStderr(t *testing.T) {
	err := formatTrayHostExitError(nil, nil, errors.New("exit status 1"), "ModuleNotFoundError: No module named 'gi'\n")
	if err == nil {
		t.Fatal("expected non-nil error on unexpected tray host crash")
	}
	if !strings.Contains(err.Error(), "No module named 'gi'") {
		t.Fatalf("expected stderr details in error, got: %v", err)
	}

	if err := formatTrayHostExitError(context.Canceled, nil, errors.New("signal: killed"), ""); err != nil {
		t.Fatalf("expected nil error on graceful context cancellation, got: %v", err)
	}
}

func TestLinuxTrayScriptSyntaxAndFeatures(t *testing.T) {
	for _, want := range []string{
		`set_title("Go-Share")`,
		`set_icon_theme_path`,
		`go-share-running`,
		`go-share-stopped`,
		`"NOTIFY"`,
	} {
		if !strings.Contains(linuxTrayPy, want) {
			t.Fatalf("expected linuxTrayPy to contain %q", want)
		}
	}

	var py string
	for _, cand := range []string{"python3", "python"} {
		p, err := exec.LookPath(cand)
		if err != nil {
			continue
		}
		if out, err := exec.Command(p, "--version").CombinedOutput(); err == nil && strings.Contains(string(out), "Python 3.") {
			py = p
			break
		}
	}
	if py != "" {
		script := filepath.Join(t.TempDir(), "tray_check.py")
		if err := os.WriteFile(script, []byte(linuxTrayPy), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(py, "-m", "py_compile", script).CombinedOutput(); err != nil {
			t.Fatalf("linuxTrayPy syntax error: %v\n%s", err, out)
		}
	}
}

func TestTrayControllerDeduplicatesUnchangedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/mesh/self" {
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID: "node-tray-2",
				Name:   "Desktop",
				URLs:   []string{"https://192.168.0.105:8443"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	var hostIn, out, errOut bytes.Buffer
	ctrl := newTrayController(trayDeps{
		serverURL:    srv.URL,
		autoStart:    false,
		pollInterval: 10 * time.Second,
		httpClient:   srv.Client(),
	}, &hostIn, &out, &errOut)

	ctrl.probeStatus(t.Context())
	ctrl.probeStatus(t.Context())
	ctrl.probeStatus(t.Context())

	if count := strings.Count(hostIn.String(), "STATUS|running|"); count != 1 {
		t.Fatalf("expected unchanged STATUS emitted once, got %d:\n%s", count, hostIn.String())
	}
}

func TestTrayControllerSurfacesEarlyChildExitError(t *testing.T) {
	var hostIn, out, errOut bytes.Buffer
	stderrBuf := &cappedBuffer{max: 4096}

	ctrl := newTrayController(trayDeps{
		serverURL:    "http://127.0.0.1:1",
		autoStart:    true,
		pollInterval: 10 * time.Second,
		startServerFn: func(sctx context.Context) (*exec.Cmd, error) {
			// Run a quick command that writes to stderr and exits non-zero.
			cmd := exec.CommandContext(sctx, "sh", "-c", "echo 'bind: address already in use' >&2; exit 2")
			cmd.Stderr = stderrBuf
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		lastServerStderrFn: func() string { return stderrBuf.String() },
	}, &hostIn, &out, &errOut)

	ctrl.startManagedServer(t.Context())

	if !strings.Contains(errOut.String(), "address already in use") {
		t.Fatalf("expected early child stderr surfaced to errOut, got: %q", errOut.String())
	}
	if !strings.Contains(hostIn.String(), "NOTIFY|Go-Share|Server exited early") {
		t.Fatalf("expected desktop notification on early child exit, got:\n%s", hostIn.String())
	}
}
