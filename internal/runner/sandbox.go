package runner

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	SandboxModeDocker = "docker"
	SandboxModeApple  = "apple"
	SandboxModeOff    = "off"

	SandboxRunIDEnv       = "CLAWSCAN_SANDBOX_RUN_ID"
	SandboxRunIDLabel     = "org.openclaw.clawscan.run-id"
	SandboxCommandIDLabel = "org.openclaw.clawscan.command-id"

	DefaultSandboxImage = "ghcr.io/openclaw/clawscan-runtime:latest"
)

var sandboxRunIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

type SandboxOptions struct {
	Mode   string
	Image  string
	Env    []string
	Mounts []SandboxMount
}

type SandboxMount struct {
	Path  string `json:"path"`
	Write bool   `json:"write,omitempty"`
}

type SandboxMetadata struct {
	Mode    string         `json:"mode"`
	Image   string         `json:"image,omitempty"`
	Network string         `json:"network,omitempty"`
	Env     []string       `json:"env,omitempty"`
	Mounts  []SandboxMount `json:"mounts,omitempty"`
}

type resolvedSandbox struct {
	Mode  string
	Image string
}

type sandboxCommandRunner struct {
	Mode     string
	Host     CommandRunner
	Env      map[string]string
	Image    string
	EnvNames []string
	Mounts   []SandboxMount
}

func resolveSandbox(opts Options, env map[string]string) (resolvedSandbox, error) {
	mode := strings.TrimSpace(opts.Sandbox.Mode)
	if mode == "" {
		mode = strings.TrimSpace(env["CLAWSCAN_SANDBOX"])
	}
	if mode == "" {
		mode = SandboxModeDocker
	}
	mode = strings.ToLower(mode)
	if err := validateSandboxMode(mode, "CLAWSCAN_SANDBOX"); err != nil {
		return resolvedSandbox{}, err
	}

	image := strings.TrimSpace(opts.Sandbox.Image)
	if image == "" {
		image = strings.TrimSpace(env["CLAWSCAN_SANDBOX_IMAGE"])
	}
	if image == "" && containerSandbox(mode) {
		image = DefaultSandboxImage
	}
	return resolvedSandbox{Mode: mode, Image: image}, nil
}

func containerSandbox(mode string) bool {
	return mode == SandboxModeDocker || mode == SandboxModeApple
}

func validateSandboxMode(mode string, source string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case SandboxModeDocker, SandboxModeApple, SandboxModeOff:
		return nil
	default:
		return fmt.Errorf("Unsupported %s mode: %s (valid: docker, apple, off)", source, mode)
	}
}

func sandboxMetadata(opts Options, env map[string]string) (SandboxMetadata, error) {
	sandbox, err := resolveSandbox(opts, env)
	if err != nil {
		return SandboxMetadata{}, err
	}
	metadata := SandboxMetadata{Mode: sandbox.Mode}
	if containerSandbox(sandbox.Mode) {
		metadata.Image = sandbox.Image
		metadata.Network = "on"
		metadata.Env = sandboxEnvNames(opts, env)
		metadata.Mounts = effectiveSandboxMounts(opts.Sandbox.Mounts)
	}
	return metadata, nil
}

func mustSandboxMetadata(opts Options, env map[string]string) SandboxMetadata {
	metadata, err := sandboxMetadata(opts, env)
	if err != nil {
		return SandboxMetadata{Mode: SandboxModeDocker, Image: DefaultSandboxImage, Network: "on"}
	}
	return metadata
}

func sandboxMetadataForOptionList(optsList []Options, env map[string]string) SandboxMetadata {
	if len(optsList) == 0 {
		return SandboxMetadata{}
	}
	first := mustSandboxMetadata(optsList[0], env)
	for _, opts := range optsList[1:] {
		next := mustSandboxMetadata(opts, env)
		if next.Mode != first.Mode ||
			next.Image != first.Image ||
			next.Network != first.Network ||
			strings.Join(next.Env, "\x00") != strings.Join(first.Env, "\x00") ||
			!slices.Equal(next.Mounts, first.Mounts) {
			return SandboxMetadata{Mode: "mixed"}
		}
	}
	return first
}

func effectiveSandboxMounts(mounts []SandboxMount) []SandboxMount {
	permissions := make(map[string]bool, len(mounts))
	for _, mount := range mounts {
		path := filepath.Clean(mount.Path)
		if !filepath.IsAbs(path) {
			continue
		}
		permissions[path] = mount.Write
	}
	paths := sortedKeys(permissions)
	effective := make([]SandboxMount, 0, len(paths))
	for _, path := range paths {
		effective = append(effective, SandboxMount{Path: path, Write: permissions[path]})
	}
	return effective
}

func commandRunnerForOptions(opts Options, ctx RunContext, env map[string]string) (CommandRunner, SandboxMetadata, error) {
	metadata, err := sandboxMetadata(opts, env)
	if err != nil {
		return nil, SandboxMetadata{}, err
	}
	if ctx.CommandRunner != nil {
		return ctx.CommandRunner, metadata, nil
	}
	host := ctx.HostCommandRunner
	if host == nil {
		host = defaultCommandRunner{Env: env, Progress: ctx.progress}
	}
	if metadata.Mode == SandboxModeOff {
		return host, metadata, nil
	}
	if requiresCommandExecution(opts) {
		availability := ctx.DockerAvailability
		if metadata.Mode == SandboxModeApple {
			availability = ctx.AppleAvailability
		}
		if availability == nil {
			availability = func() error { return sandboxRuntimeAvailable(metadata.Mode) }
		}
		if err := availability(); err != nil {
			name := "Docker"
			if metadata.Mode == SandboxModeApple {
				name = "Apple Container"
			}
			return nil, metadata, fmt.Errorf("%s sandbox is required for selected command-backed scanners or judge; selected runtime unavailable, install/start it (no fallback): %w", name, err)
		}
	}
	return sandboxCommandRunner{
		Mode:     metadata.Mode,
		Host:     host,
		Env:      env,
		Image:    metadata.Image,
		EnvNames: metadata.Env,
		Mounts:   metadata.Mounts,
	}, metadata, nil
}

func sandboxRuntimeAvailable(mode string) error {
	command, args := "docker", []string{"info"}
	if mode == SandboxModeApple {
		command, args = "container", []string{"list"}
	} else if mode != SandboxModeDocker {
		return fmt.Errorf("unsupported sandbox runtime %q", mode)
	}
	path, err := exec.LookPath(command)
	if err != nil {
		return fmt.Errorf("%s executable not found: %w", command, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, path, args...).Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s service probe: %w", command, ctx.Err())
		}
		return fmt.Errorf("%s service probe failed: %w", command, err)
	}
	return nil
}

func (runner sandboxCommandRunner) Run(command string, args []string, cwd string, timeout time.Duration) (CommandOutput, error) {
	return runner.RunContext(context.Background(), command, args, cwd, timeout)
}

func (runner sandboxCommandRunner) RunContext(ctx context.Context, command string, args []string, cwd string, timeout time.Duration) (CommandOutput, error) {
	commandName := "docker"
	runtimeArgs := []string{"run", "--rm", "--network", "bridge"}
	if runner.Mode == SandboxModeApple {
		commandName = "container"
		runtimeArgs = []string{"run", "--rm"}
	} else if runner.Mode != "" && runner.Mode != SandboxModeDocker {
		return CommandOutput{Started: boolPointer(false)}, fmt.Errorf("unsupported sandbox runtime %q", runner.Mode)
	}
	if runID := strings.TrimSpace(runner.Env[SandboxRunIDEnv]); runID != "" {
		if !sandboxRunIDPattern.MatchString(runID) {
			return CommandOutput{Started: boolPointer(false)}, fmt.Errorf("%s must be 1-64 letters, digits, dots, underscores or hyphens, starting with a letter or digit", SandboxRunIDEnv)
		}
		runtimeArgs = append(runtimeArgs,
			"--label", SandboxRunIDLabel+"="+runID,
			"--label", SandboxCommandIDLabel+"="+rand.Text(),
		)
	}
	for _, name := range runner.EnvNames {
		if strings.TrimSpace(runner.Env[name]) != "" {
			runtimeArgs = append(runtimeArgs, "-e", name)
		}
	}
	mounts, err := sandboxMounts(runner.Mode, cwd, args, runner.Mounts)
	if err != nil {
		return CommandOutput{Started: boolPointer(false)}, err
	}
	if runner.Mode == SandboxModeApple {
		var cleanup func()
		mounts, cleanup, err = stageAppleFileMounts(mounts)
		defer cleanup()
		if err != nil {
			return CommandOutput{Started: boolPointer(false)}, err
		}
	}
	for _, mount := range mounts {
		runtimeArgs = append(runtimeArgs, "--mount", mount)
	}
	if cwd != "" {
		runtimeArgs = append(runtimeArgs, "-w", cwd)
	}
	runtimeArgs = append(runtimeArgs, runner.Image, command)
	runtimeArgs = append(runtimeArgs, args...)
	host := &boundCommandRunner{ctx: ctx, runner: runner.Host}
	output, err := host.Run(commandName, runtimeArgs, "", timeout)
	if output.Started != nil && *output.Started {
		output.Started = nil
	}
	return output, err
}

func sandboxMounts(mode string, cwd string, args []string, extra []SandboxMount) ([]string, error) {
	mounts := map[string]bool{}
	add := func(path string, readOnly bool) {
		if path == "" {
			return
		}
		clean := filepath.Clean(path)
		if !filepath.IsAbs(clean) {
			return
		}
		if existing, err := os.Stat(clean); err == nil {
			mounts[clean] = readOnly || !existing.IsDir()
		}
	}
	add(cwd, false)
	for _, arg := range args {
		add(arg, true)
	}
	for _, mount := range extra {
		clean := filepath.Clean(mount.Path)
		if !filepath.IsAbs(clean) {
			continue
		}
		mounts[clean] = !mount.Write
	}
	sources := sortedKeys(mounts)
	out := make([]string, 0, len(sources))
	for _, source := range sources {
		if mode == SandboxModeApple && strings.ContainsAny(source, ",=\"\r\n\x00") {
			return nil, fmt.Errorf("Apple Container mount paths cannot contain commas, equals signs, quotes, newlines or NUL")
		}
		out = append(out, dockerMountSpec(source, mounts[source]))
	}
	return out, nil
}

func dockerMountSpec(source string, readOnly bool) string {
	fields := []string{"type=bind", "source=" + source, "target=" + source}
	if readOnly {
		fields = append(fields, "readonly")
	}
	// Docker parses the entire --mount value as one CSV record. strings.Builder
	// writes cannot fail, so encoding needs no separate escaping fallback.
	var buf strings.Builder
	writer := csv.NewWriter(&buf)
	_ = writer.Write(fields)
	writer.Flush()
	return strings.TrimSuffix(buf.String(), "\n")
}

func sandboxEnvNames(opts Options, env map[string]string) []string {
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" {
			seen[name] = true
		}
	}
	for _, name := range opts.Sandbox.Env {
		add(name)
	}
	for _, req := range requirements(opts, env) {
		add(req.EnvVar)
	}
	for _, scanner := range opts.Scanners {
		if opts.ScannerResultPaths[scanner] != "" {
			continue
		}
		adapter, ok := registryForOptions(opts).Adapter(scanner)
		if !ok {
			continue
		}
		info := adapter.Info()
		for _, name := range info.RequiredEnv {
			add(name)
		}
		for _, name := range info.OptionalEnv {
			if strings.TrimSpace(env[name]) != "" {
				add(name)
			}
		}
	}
	return sortedKeys(seen)
}

func requiresCommandExecution(opts Options) bool {
	if opts.Judge != nil || opts.Overview != nil {
		return true
	}
	for _, scanner := range opts.Scanners {
		if opts.ScannerResultPaths[scanner] != "" {
			continue
		}
		adapter, ok := registryForOptions(opts).Adapter(scanner)
		if !ok {
			continue
		}
		if commandBackedScanner(adapter) {
			return true
		}
	}
	return false
}

func stageAppleFileMounts(mounts []string) ([]string, func(), error) {
	staged := map[string]string{}
	cleanup := func() {
		for _, dir := range staged {
			_ = os.RemoveAll(dir)
		}
	}
	out := make([]string, 0, len(mounts))
	for _, spec := range mounts {
		fields, err := csv.NewReader(strings.NewReader(spec)).Read()
		if err != nil {
			return nil, cleanup, err
		}
		source := strings.TrimPrefix(fields[1], "source=")
		info, err := os.Stat(source)
		if err != nil || info.IsDir() {
			out = append(out, spec)
			continue
		}
		if !info.Mode().IsRegular() || !slices.Contains(fields, "readonly") {
			return nil, cleanup, fmt.Errorf("Apple Container supports only read-only regular file mounts")
		}
		parent := filepath.Dir(source)
		dir := staged[parent]
		if dir == "" {
			dir, err = os.MkdirTemp("", "clawscan-apple-files-")
			if err != nil {
				return nil, cleanup, err
			}
			staged[parent] = dir
			out = append(out, "type=bind,source="+dir+",target="+parent+",readonly")
		}
		input, err := os.Open(source)
		if err != nil {
			return nil, cleanup, err
		}
		output, err := os.OpenFile(filepath.Join(dir, filepath.Base(source)), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			_ = input.Close()
			return nil, cleanup, err
		}
		_, copyErr := io.Copy(output, input)
		_ = input.Close()
		closeErr := output.Close()
		if copyErr != nil {
			return nil, cleanup, copyErr
		}
		if closeErr != nil {
			return nil, cleanup, closeErr
		}
	}
	return out, cleanup, nil
}
