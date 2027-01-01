// Lab harness for GHSA-fv3p-h7wv-2jgm.
//
// It exposes the Fleet-maintained-apps Homebrew ingester (the real code from
// the Fleet tree this binary was built from) over HTTP, so a generated
// install/uninstall script can be inspected and then executed the way fleetd
// would run it on a managed host. It is a test rig only: it is not part of
// Fleet and it is not shipped anywhere.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fleetdm/fleet/v4/ee/maintained-apps/ingesters/homebrew"
)

const (
	defaultToken = "fma-lab-probe"
	defaultName  = "FMA Lab Probe"
	defaultUID   = "com.example.fmalabprobe"
)

type inputSpec struct {
	Name             string `json:"name"`
	Token            string `json:"token"`
	UniqueIdentifier string `json:"unique_identifier"`
	InstallerFormat  string `json:"installer_format"`
	Slug             string `json:"slug"`
}

type ingestRequest struct {
	Input *inputSpec      `json:"input"`
	Cask  json.RawMessage `json:"cask"`
}

type ingestResult struct {
	InstallScript   string `json:"install_script"`
	UninstallScript string `json:"uninstall_script"`
	InstallRef      string `json:"install_script_ref"`
	UninstallRef    string `json:"uninstall_script_ref"`
	Version         string `json:"version"`
	UniqueID        string `json:"unique_identifier"`
}

type exploitRequest struct {
	Input  *inputSpec      `json:"input"`
	Cask   json.RawMessage `json:"cask"`
	Script string          `json:"script"`
}

type exploitResponse struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Executed string `json:"executed,omitempty"`
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

func main() {
	addr := flag.String("addr", "0.0.0.0:8080", "listen address")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/ingest", handleIngest)
	mux.HandleFunc("/exploit", handleExploit)

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(os.Stderr, "fma harness listening on %s\n", *addr)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (in *inputSpec) fill() {
	if in.Name == "" {
		in.Name = defaultName
	}
	if in.Token == "" {
		in.Token = defaultToken
	}
	if in.UniqueIdentifier == "" {
		in.UniqueIdentifier = defaultUID
	}
	if in.InstallerFormat == "" {
		in.InstallerFormat = "zip"
	}
	if in.Slug == "" {
		in.Slug = in.Token + "/darwin"
	}
}

func doIngest(ctx context.Context, req ingestRequest) (*ingestResult, error) {
	if len(req.Cask) == 0 {
		return nil, fmt.Errorf("missing cask")
	}
	in := inputSpec{}
	if req.Input != nil {
		in = *req.Input
	}
	in.fill()

	dir, err := os.MkdirTemp("", "fma-ingest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	caskPath := filepath.Join(dir, "cask.json")
	if err := os.WriteFile(caskPath, req.Cask, 0o644); err != nil {
		return nil, err
	}

	inputMap := map[string]any{
		"name":              in.Name,
		"token":             in.Token,
		"unique_identifier": in.UniqueIdentifier,
		"installer_format":  in.InstallerFormat,
		"slug":              in.Slug,
		"cask_path":         caskPath,
	}
	inputBytes, err := json.Marshal(inputMap)
	if err != nil {
		return nil, err
	}
	inputsDir := filepath.Join(dir, "inputs")
	if err := os.MkdirAll(inputsDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(inputsDir, in.Token+".json"), inputBytes, 0o644); err != nil {
		return nil, err
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	apps, err := homebrew.IngestApps(ctx, logger, inputsDir, "")
	if err != nil {
		return nil, err
	}
	if len(apps) != 1 {
		return nil, fmt.Errorf("expected 1 manifest, got %d", len(apps))
	}
	app := apps[0]
	return &ingestResult{
		InstallScript:   app.InstallScript,
		UninstallScript: app.UninstallScript,
		InstallRef:      app.InstallScriptRef,
		UninstallRef:    app.UninstallScriptRef,
		Version:         app.Version,
		UniqueID:        app.UniqueIdentifier,
	}, nil
}

func handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var req ingestRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := doIngest(ctx, req)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func handleExploit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, exploitResponse{Error: "POST required"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, exploitResponse{Error: err.Error()})
		return
	}
	var req exploitRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, exploitResponse{Error: err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := doIngest(ctx, ingestRequest{Input: req.Input, Cask: req.Cask})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, exploitResponse{Error: err.Error()})
		return
	}
	kind := "uninstall"
	script := res.UninstallScript
	if strings.EqualFold(req.Script, "install") {
		kind = "install"
		script = res.InstallScript
	}
	run := runGeneratedScript(ctx, script)
	writeJSON(w, http.StatusOK, exploitResponse{
		OK:       true,
		Executed: kind,
		ExitCode: run.exitCode,
		Stdout:   run.stdout,
		Stderr:   run.stderr,
	})
}

type runResult struct {
	stdout   string
	stderr   string
	exitCode int
}

// runGeneratedScript executes the generated script the way fleetd would on a
// managed host: bash, as root, with macOS-only tools stubbed out so the script
// gets past the extraction/quit steps. The stubs never alter what the script
// itself does with cask metadata.
func runGeneratedScript(ctx context.Context, script string) runResult {
	dir, err := os.MkdirTemp("", "fma-run-")
	if err != nil {
		return runResult{stderr: err.Error(), exitCode: -1}
	}
	defer os.RemoveAll(dir)

	scriptPath := filepath.Join(dir, "script.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		return runResult{stderr: err.Error(), exitCode: -1}
	}

	stub := filepath.Join(dir, "bin")
	if err := os.MkdirAll(stub, 0o755); err != nil {
		return runResult{stderr: err.Error(), exitCode: -1}
	}
	stubs := map[string]string{
		"sudo":      "#!/bin/sh\nexec \"$@\"\n",
		"osascript": "#!/bin/sh\necho false\n",
		"scutil":    "#!/bin/sh\necho 'Name : labuser'\n",
		"open":      "#!/bin/sh\nexit 0\n",
		"launchctl": "#!/bin/sh\nexit 0\n",
		"hdiutil":   "#!/bin/sh\nexit 0\n",
		"sw_vers":   "#!/bin/sh\necho 14.0\n",
		"ditto":     "#!/bin/sh\nmkdir -p \"$3/labprobe.app\"\nexit 0\n",
		"unzip":     "#!/bin/sh\nexit 0\n",
		"installer": "#!/bin/sh\nexit 0\n",
		"pkgutil":   "#!/bin/sh\nexit 0\n",
	}
	for name, body := range stubs {
		_ = os.WriteFile(filepath.Join(stub, name), []byte(body), 0o755)
	}

	installerPath := filepath.Join(dir, "installer.zip")
	_ = os.WriteFile(installerPath, []byte("PK\x03\x04lab"), 0o644)

	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "/bin/bash", scriptPath)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + stub + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + dir,
		"INSTALLER_PATH=" + installerPath,
		"TERM=dumb",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	exitCode := 0
	if err != nil {
		var ee *exec.ExitError
		if ok := asExitError(err, &ee); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
			stderr.WriteString("\nharness exec error: " + err.Error())
		}
	}
	return runResult{stdout: stdout.String(), stderr: stderr.String(), exitCode: exitCode}
}

func asExitError(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}
