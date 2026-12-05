package profiles

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/openclaw/clawscan/internal/runner"
	"gopkg.in/yaml.v3"
)

//go:embed clawhub-template/clawscan.yml clawhub/clawscan.yml clawhub/prompt.md clawhub/decisions.md clawhub/output.schema.json clawhub/overview.md clawhub/overview.schema.json clawhub/evidence-judge.md clawhub/evidence-judge.schema.json clawhub/evidence-overview.md clawhub/evidence-review.md clawhub/evidence-review.schema.json clawhub/evidence-judge-staged.md openclaw-install-policy/clawscan.yml
var builtinFiles embed.FS

var builtinProfileConfigPaths = []string{
	"clawhub-template/clawscan.yml",
	"clawhub/clawscan.yml",
	"openclaw-install-policy/clawscan.yml",
}

type Config struct {
	Version  int                `yaml:"version"`
	Sandbox  *Sandbox           `yaml:"sandbox,omitempty"`
	Profiles map[string]Profile `yaml:"profiles"`
}

type Profile struct {
	ScannerEnvDefaults map[string]string `yaml:"scannerEnvDefaults,omitempty"`
	Scanners           []ProfileScanner  `yaml:"scanners"`
	// PluginScanners, when set, replaces Scanners for OpenClaw plugin targets.
	// Skill, file and URL targets keep Scanners. An explicit --scanner list
	// overrides both.
	PluginScanners []string          `yaml:"pluginScanners,omitempty"`
	ScannerResults map[string]string `yaml:"scannerResults,omitempty"`
	Output         string            `yaml:"output,omitempty"`
	JSON           bool              `yaml:"json,omitempty"`
	Sandbox        *Sandbox          `yaml:"sandbox,omitempty"`
	Judge          *Judge            `yaml:"judge,omitempty"`
	Overview       *Overview         `yaml:"overview,omitempty"`
}

func (profile Profile) ScannerIDs() []string {
	return profileScannerIDs(profile.Scanners)
}

type ProfileScanner struct {
	ID        string              `yaml:"id"`
	Command   string              `yaml:"command,omitempty"`
	Env       []string            `yaml:"env,omitempty"`
	SecretEnv []string            `yaml:"secretEnv,omitempty"`
	Targets   []string            `yaml:"targets,omitempty"`
	Gate      *ProfileScannerGate `yaml:"gate,omitempty"`
	custom    bool
	mapping   bool
}

func profileScannerIDs(scanners []ProfileScanner) []string {
	ids := make([]string, 0, len(scanners))
	for _, scanner := range scanners {
		ids = append(ids, scanner.ID)
	}
	return ids
}

func profileScannerRegistry(scanners []ProfileScanner) (runner.ScannerRegistry, error) {
	registry := runner.DefaultScannerRegistry()
	for _, scanner := range scanners {
		if !scanner.custom {
			continue
		}
		targets := append([]string(nil), scanner.Targets...)
		if len(targets) == 0 {
			targets = []string{"skill", "url"}
		}
		adapter := runner.NewUserDefinedScanner(runner.UserDefinedScannerConfig{
			ID: scanner.ID, Command: scanner.Command, Env: scanner.Env, SecretEnv: scanner.SecretEnv, Targets: targets,
		})
		var err error
		registry, err = registry.WithAdapters(adapter)
		if err != nil {
			return runner.ScannerRegistry{}, err
		}
	}
	return registry, nil
}

func profileGateRules(scanners []ProfileScanner, selectedScannerIDs []string) map[string]runner.ScannerGatePolicy {
	rules := map[string]runner.ScannerGatePolicy{}
	selected := make(map[string]bool, len(selectedScannerIDs))
	for _, scannerID := range selectedScannerIDs {
		selected[scannerID] = true
	}
	for _, scanner := range scanners {
		if scanner.Gate == nil || !selected[scanner.ID] {
			continue
		}
		policy := runner.ScannerGatePolicy{}
		if scanner.Gate.BlockOnExitCode != nil {
			policy.BlockOnExitCode = &runner.ExitCodeRule{
				Codes: append([]int(nil), scanner.Gate.BlockOnExitCode.Codes...), Nonzero: scanner.Gate.BlockOnExitCode.Nonzero,
			}
		}
		if scanner.Gate.WarnOnExitCode != nil {
			policy.WarnOnExitCode = &runner.ExitCodeRule{
				Codes: append([]int(nil), scanner.Gate.WarnOnExitCode.Codes...), Nonzero: scanner.Gate.WarnOnExitCode.Nonzero,
			}
		}
		for _, rule := range scanner.Gate.Rules {
			policy.JSONRules = append(policy.JSONRules, runner.JSONGateRule{
				ID: rule.ID, Paths: append([]string(nil), rule.Paths...), Equals: append(json.RawMessage(nil), rule.equalsJSON...), Exists: rule.Exists, Normalize: rule.Normalize,
				Fallback: rule.Fallback, Action: rule.Action,
			})
		}
		if policy.BlockOnExitCode == nil && policy.WarnOnExitCode == nil && len(policy.JSONRules) == 0 {
			continue
		}
		rules[scanner.ID] = policy
	}
	return rules
}

type Sandbox struct {
	Mode   string         `yaml:"mode,omitempty"`
	Image  string         `yaml:"image,omitempty"`
	Env    []string       `yaml:"env,omitempty"`
	Mounts []SandboxMount `yaml:"mounts,omitempty"`
}

type SandboxMount struct {
	Path  string
	Write bool
}

type Judge struct {
	Command string `yaml:"command"`
	// EvidenceOnly gives the command scanner evidence only: no artifact copy
	// in its workspace and no {{ target.files }}. It applies only while the
	// profile's own command runs; a --judge override keeps the full workspace.
	EvidenceOnly bool `yaml:"evidenceOnly,omitempty"`
	// InputLimit declares the largest prompt the judge command accepts. A
	// rendered prompt over it is never sent.
	InputLimit *JudgeInputLimit `yaml:"inputLimit,omitempty"`
	// StagedReview delivers evidence over InputLimit in bounded review
	// chunks before the verdict. It requires evidenceOnly and inputLimit.
	StagedReview *StagedReview `yaml:"stagedReview,omitempty"`
}

type JudgeInputLimit struct {
	MaxChars           int `yaml:"maxChars"`
	MaxEstimatedTokens int `yaml:"maxEstimatedTokens"`
}

// StagedReview configures staged evidence review. It runs only when Enabled;
// the review command is the judge command with its {{ prompt:... }} and
// {{ output_schema:... }} placeholders swapped for Prompt and OutputSchema, so
// it keeps exactly the judge's confinement.
type StagedReview struct {
	Enabled      bool   `yaml:"enabled"`
	Prompt       string `yaml:"prompt"`
	OutputSchema string `yaml:"outputSchema"`
	// VerdictNotes is rendered into {{ staged_notes }} of the staged verdict
	// prompt only; single prompts render it as nothing.
	VerdictNotes string `yaml:"verdictNotes,omitempty"`
	// InputLimit bounds every staged prompt; it defaults to the judge's.
	InputLimit *JudgeInputLimit `yaml:"inputLimit,omitempty"`
	// UsageGuard is appended to the staged review and verdict commands only.
	UsageGuard              string             `yaml:"usageGuard,omitempty"`
	MaxChunks               int                `yaml:"maxChunks,omitempty"`
	MaxItemsPerChunk        int                `yaml:"maxItemsPerChunk,omitempty"`
	MaxSharedContextPercent int                `yaml:"maxSharedContextPercent,omitempty"`
	Items                   []StagedReviewItem `yaml:"items"`
}

type StagedReviewItem struct {
	Scanner   string             `yaml:"scanner"`
	Path      string             `yaml:"path"`
	GroupBy   string             `yaml:"groupBy,omitempty"`
	Manifest  []string           `yaml:"manifest,omitempty"`
	FullWhen  []StagedFieldMatch `yaml:"fullWhen,omitempty"`
	ShareKeys []string           `yaml:"shareKeys,omitempty"`
}

type StagedFieldMatch struct {
	Path   string   `yaml:"path"`
	Values []string `yaml:"values"`
}

var (
	judgePromptPlaceholder = regexp.MustCompile(`\{\{\s*prompt:[^}]*\}\}`)
	judgeSchemaPlaceholder = regexp.MustCompile(`\{\{\s*output_schema:[^}]*\}\}`)
)

// stagedReviewCommand derives the review command from the judge command by
// swapping only its prompt and output schema.
func stagedReviewCommand(judgeCommand string, staged StagedReview) (string, error) {
	if len(judgePromptPlaceholder.FindAllString(judgeCommand, -1)) != 1 || len(judgeSchemaPlaceholder.FindAllString(judgeCommand, -1)) != 1 {
		return "", errors.New("judge command must contain exactly one {{ prompt:<path> }} and one {{ output_schema:<path> }}")
	}
	command := judgePromptPlaceholder.ReplaceAllLiteralString(judgeCommand, "{{ prompt:"+staged.Prompt+" }}")
	return judgeSchemaPlaceholder.ReplaceAllLiteralString(command, "{{ output_schema:"+staged.OutputSchema+" }}"), nil
}

// Overview configures the optional overview command that writes a readable
// summary after a completed judge verdict. It never changes the verdict.
type Overview struct {
	Command      string `yaml:"command"`
	EvidenceOnly bool   `yaml:"evidenceOnly,omitempty"`
}

type resolvedProfile struct {
	profile   Profile
	sandbox   Sandbox
	configDir string
	source    string
	files     map[string][]byte
}

type cliIntent struct {
	target             string
	profile            string
	configPath         string
	discoverConfig     bool
	contextPath        string
	scanners           []string
	scannerResultPaths map[string]string
	outputPath         string
	json               bool
	judge              string
	overview           string
	noOverview         bool
	sandbox            string
	sandboxImage       string
	sandboxEnv         []string
	sandboxMounts      []SandboxMount
	benchmark          string
	benchmarkSet       bool
	split              string
	limit              int
	limitSet           bool
	offset             int
	offsetSet          bool
	predictionsOutput  string
	idsSource          string
}

var judgePathPlaceholderPattern = regexp.MustCompile(`\{\{\s*(prompt|output_schema):([^}]+)\}\}`)

// scannerIDPattern restricts user-defined scanner IDs to lowercase. IDs are
// lowercased when used as evidence file names, so allowing uppercase would let
// two case-distinct IDs (Foo and foo) collide on the same output file.
var scannerIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
var scannerTargetPlaceholderPattern = regexp.MustCompile(`\{\{\s*target\s*\}\}`)

// envVarNamePattern matches a bare environment variable name. Declared scanner
// env entries must be names only; an inline value (API_TOKEN=secret) would leak
// into requirement diagnostics, the artifact env map, and the Docker sandbox.
var envVarNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// maxScannerIDLength bounds user-defined scanner IDs so <id>.json evidence file
// names stay within filesystem limits.
const maxScannerIDLength = 64

type ResolvedRunSet struct {
	Options     []runner.Options
	OutputPath  string
	JSON        bool
	AllProfiles bool
}

func ResolveArgs(args []string, cwd string) (runner.Options, error) {
	resolved, err := ResolveRunSet(args, cwd)
	if err != nil {
		return runner.Options{}, err
	}
	if resolved.AllProfiles {
		return runner.Options{}, errors.New("--config without --profile resolves multiple profiles")
	}
	return resolved.Options[0], nil
}

func ResolveRunSet(args []string, cwd string) (ResolvedRunSet, error) {
	intent, err := parseCLIIntent(args)
	if err != nil {
		return ResolvedRunSet{}, err
	}
	return resolveRunSetIntent(intent, cwd)
}

func ResolveBenchmarkRunSet(benchmarkID string, args []string, cwd string) (ResolvedRunSet, error) {
	intent, err := parseCLIIntent(args)
	if err != nil {
		return ResolvedRunSet{}, err
	}
	if intent.target != "" {
		return ResolvedRunSet{}, errors.New("clawscan benchmark does not accept a scan target")
	}
	intent.benchmark = benchmarkID
	intent.benchmarkSet = true
	return resolveRunSetIntent(intent, cwd)
}

func resolveRunSetIntent(intent cliIntent, cwd string) (ResolvedRunSet, error) {
	var err error
	if cwd == "" {
		cwd, err = os.Getwd()
		if err != nil {
			return ResolvedRunSet{}, err
		}
	}
	if !hasExplicitRunSelection(intent) {
		return ResolvedRunSet{}, explicitRunSelectionError()
	}
	if intent.configPath != "" && intent.profile == "" {
		return resolveAllConfigProfiles(intent, cwd)
	}
	// Discovery without a profile would record the discovered file as the
	// run's ConfigSource while applying none of its settings — a provenance
	// claim the run does not honor. Reject instead of misleading.
	if intent.discoverConfig && intent.profile == "" {
		return ResolvedRunSet{}, errors.New("--discover-config requires --profile; use --config <path> to run every profile in a config")
	}

	profileName := ""
	configSource := ""
	loadedConfigPath := ""
	selected := resolvedProfile{profile: Profile{}}
	if intent.profile != "" || intent.configPath != "" || intent.discoverConfig {
		registry, loadedConfig, err := loadConfigs(cwd, intent.configPath, intent.discoverConfig)
		if err != nil {
			return ResolvedRunSet{}, err
		}
		if loadedConfig != "" {
			configSource = loadedConfig
			loadedConfigPath = loadedConfig
		}
		if intent.profile != "" {
			profileName = intent.profile
			var ok bool
			selected, ok = registry.Profile(profileName)
			if !ok {
				return ResolvedRunSet{}, unknownProfileError(profileName, registry.IDs())
			}
			// selected.source is authoritative: a profile served from
			// embedded YAML is "built-in" even when an unrelated project
			// config was loaded alongside it.
			if selected.source == "built-in" {
				configSource = "built-in"
			}
		}
	}

	opts, err := resolveProfileOptions(intent, selected, profileName)
	if err != nil {
		return ResolvedRunSet{}, err
	}
	opts.ConfigSource = configSource
	opts.LoadedConfigPath = loadedConfigPath
	opts.DiscoverConfig = intent.discoverConfig
	if intent.benchmarkSet {
		opts.Benchmark, err = runner.NewBenchmarkOptions(intent.benchmark, intent.split, intent.limit, intent.offset, intent.predictionsOutput, intent.idsSource)
		if err != nil {
			return ResolvedRunSet{}, err
		}
	}
	return ResolvedRunSet{
		Options:    []runner.Options{opts},
		OutputPath: opts.OutputPath,
		JSON:       opts.JSON,
	}, nil
}

func resolveProfileOptions(intent cliIntent, selected resolvedProfile, profileName string) (runner.Options, error) {
	finalArgs, files, err := buildRunnerArgs(intent, selected, profileName)
	if err != nil {
		return runner.Options{}, err
	}
	scannerRegistry, err := profileScannerRegistry(selected.profile.Scanners)
	if err != nil {
		return runner.Options{}, err
	}
	opts, err := runner.ParseArgsWithRegistry(finalArgs, scannerRegistry)
	if err != nil {
		return runner.Options{}, err
	}
	opts.ScannerEnvDefaults = selected.profile.ScannerEnvDefaults
	opts.Profile = profileName
	opts.GateRules = profileGateRules(selected.profile.Scanners, opts.Scanners)
	if len(intent.scanners) == 0 {
		opts.PluginScanners = append([]string(nil), selected.profile.PluginScanners...)
		attachPluginOnlyScannerResults(&opts, intent, selected)
	}
	if opts.Judge != nil {
		opts.Judge.Files = files
	}
	if opts.Overview != nil {
		opts.Overview.Files = files
	}
	applyEvidenceOnly(&opts, intent, selected.profile)
	applyJudgeInputLimit(&opts, intent, selected)
	return opts, nil
}

func hasExplicitRunSelection(intent cliIntent) bool {
	return len(intent.scanners) > 0 || intent.profile != "" || intent.configPath != "" || intent.benchmarkSet
}

func explicitRunSelectionError() error {
	return errors.New("No scanner, profile, or config selected. Pass --scanner, --profile, or --config. Use `clawscan benchmark <benchmark-id>` for benchmark runs.")
}

func loadConfigs(cwd string, explicitConfig string, discover bool) (ProfileRegistry, string, error) {
	registry := DefaultProfileRegistry()

	var projectPath string
	var err error
	if explicitConfig != "" {
		projectPath = explicitConfig
		if !filepath.IsAbs(projectPath) {
			projectPath = filepath.Join(cwd, projectPath)
		}
		projectPath = filepath.Clean(projectPath)
	} else if discover {
		projectPath, err = discoverConfig(cwd)
		if err != nil {
			return ProfileRegistry{}, "", err
		}
	}
	if projectPath == "" {
		return registry, "", nil
	}
	projectProfiles, err := loadProjectProfiles(projectPath)
	if err != nil {
		return ProfileRegistry{}, "", err
	}
	registry, err = registry.Merge(projectProfiles)
	if err != nil {
		return ProfileRegistry{}, "", err
	}
	return registry, projectPath, nil
}

func resolveAllConfigProfiles(intent cliIntent, cwd string) (ResolvedRunSet, error) {
	if intent.benchmarkSet {
		return ResolvedRunSet{}, errors.New("clawscan benchmark requires --profile when --config is passed")
	}
	projectPath := intent.configPath
	if !filepath.IsAbs(projectPath) {
		projectPath = filepath.Join(cwd, projectPath)
	}
	projectProfiles, err := loadProjectProfiles(projectPath)
	if err != nil {
		return ResolvedRunSet{}, err
	}
	profileNames := sortedKeys(projectProfiles)
	if len(profileNames) == 0 {
		return ResolvedRunSet{}, fmt.Errorf("ClawScan config %s defines no profiles", projectPath)
	}
	registry, err := DefaultProfileRegistry().Merge(projectProfiles)
	if err != nil {
		return ResolvedRunSet{}, err
	}
	resolved := ResolvedRunSet{
		Options:     []runner.Options{},
		OutputPath:  intent.outputPath,
		JSON:        intent.json,
		AllProfiles: true,
	}
	for _, profileName := range profileNames {
		selected, ok := registry.Profile(profileName)
		if !ok {
			return ResolvedRunSet{}, unknownProfileError(profileName, registry.IDs())
		}
		opts, err := resolveProfileOptions(intent, selected, profileName)
		if err != nil {
			return ResolvedRunSet{}, err
		}
		opts.ConfigSource = filepath.Clean(projectPath)
		opts.LoadedConfigPath = opts.ConfigSource
		opts.OutputPath = ""
		opts.JSON = false
		resolved.JSON = resolved.JSON || selected.profile.JSON
		resolved.Options = append(resolved.Options, opts)
	}
	return resolved, nil
}

func loadProjectProfiles(projectPath string) (map[string]resolvedProfile, error) {
	projectConfig, err := readConfigFile(projectPath)
	if err != nil {
		return nil, err
	}
	projectProfiles := map[string]resolvedProfile{}
	mergeProfiles(projectProfiles, projectConfig, filepath.Dir(projectPath), projectPath, nil)
	return projectProfiles, nil
}

func loadBuiltinProfiles() (map[string]resolvedProfile, error) {
	files, err := loadBuiltinProfileFiles()
	if err != nil {
		return nil, err
	}
	profiles := map[string]resolvedProfile{}
	for _, path := range builtinProfileConfigPaths {
		configPath := path
		config, err := readConfigBytes("embedded built-in profile "+configPath, func() ([]byte, error) {
			return builtinFiles.ReadFile(configPath)
		})
		if err != nil {
			return nil, err
		}
		mergeProfiles(profiles, config, filepath.Dir(configPath), "built-in", files)
	}
	return profiles, nil
}

func loadBuiltinProfileFiles() (map[string][]byte, error) {
	paths := []string{
		"clawhub/prompt.md",
		"clawhub/decisions.md",
		"clawhub/output.schema.json",
		"clawhub/overview.md",
		"clawhub/overview.schema.json",
		"clawhub/evidence-judge.md",
		"clawhub/evidence-judge.schema.json",
		"clawhub/evidence-overview.md",
		"clawhub/evidence-review.md",
		"clawhub/evidence-review.schema.json",
		"clawhub/evidence-judge-staged.md",
	}
	files := map[string][]byte{}
	for _, path := range paths {
		content, err := builtinFiles.ReadFile(path)
		if err != nil {
			return nil, err
		}
		files[path] = content
	}
	return files, nil
}

func readConfigFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read ClawScan config %s: %w", path, err)
	}
	return readConfigBytes(path, func() ([]byte, error) {
		return data, nil
	})
}

func readConfigBytes(label string, read func() ([]byte, error)) (Config, error) {
	data, err := read()
	if err != nil {
		return Config{}, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("parse ClawScan config %s: %w", label, err)
	}
	if config.Version != 1 {
		return Config{}, fmt.Errorf("Unsupported ClawScan config version: %d", config.Version)
	}
	if config.Profiles == nil {
		config.Profiles = map[string]Profile{}
	}
	return config, nil
}

func mergeProfiles(out map[string]resolvedProfile, config Config, configDir string, source string, files map[string][]byte) {
	for name, profile := range config.Profiles {
		out[name] = resolvedProfile{
			profile:   profile,
			sandbox:   mergeSandbox(config.Sandbox, profile.Sandbox),
			configDir: configDir,
			source:    source,
			files:     files,
		}
	}
}

func mergeSandbox(defaults *Sandbox, override *Sandbox) Sandbox {
	var out Sandbox
	if defaults != nil {
		out = *defaults
		out.Env = append([]string(nil), defaults.Env...)
		out.Mounts = append([]SandboxMount(nil), defaults.Mounts...)
	}
	if override != nil {
		if override.Mode != "" {
			out.Mode = override.Mode
		}
		if override.Image != "" {
			out.Image = override.Image
		}
		if len(override.Env) > 0 {
			out.Env = append(out.Env, override.Env...)
		}
		if len(override.Mounts) > 0 {
			out.Mounts = append(out.Mounts, override.Mounts...)
		}
	}
	out.Env = dedupeStrings(out.Env)
	return out
}

func discoverConfig(cwd string) (string, error) {
	current, err := filepath.Abs(cwd)
	if err != nil {
		return "", err
	}
	for {
		yml := filepath.Join(current, ".clawscan.yml")
		yamlPath := filepath.Join(current, ".clawscan.yaml")
		ymlExists := fileExists(yml)
		yamlExists := fileExists(yamlPath)
		if ymlExists && yamlExists {
			return "", fmt.Errorf("Ambiguous ClawScan config files: %s and %s", yml, yamlPath)
		}
		if ymlExists {
			return yml, nil
		}
		if yamlExists {
			return yamlPath, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", nil
		}
		current = parent
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func parseCLIIntent(args []string) (cliIntent, error) {
	intent := cliIntent{scannerResultPaths: map[string]string{}}
	start := 0
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		intent.target = args[0]
		start = 1
	}
	stringOptions := map[string]*string{
		"--profile":            &intent.profile,
		"--config":             &intent.configPath,
		"--context":            &intent.contextPath,
		"--output":             &intent.outputPath,
		"--judge":              &intent.judge,
		"--overview":           &intent.overview,
		"--sandbox":            &intent.sandbox,
		"--sandbox-image":      &intent.sandboxImage,
		"--split":              &intent.split,
		"--predictions-output": &intent.predictionsOutput,
		"--ids":                &intent.idsSource,
	}
	for i := start; i < len(args); i++ {
		arg := args[i]
		if option := stringOptions[arg]; option != nil {
			value, next, err := readValue(args, i, arg)
			if err != nil {
				return cliIntent{}, err
			}
			*option = value
			i = next
			continue
		}
		switch arg {
		case "--discover-config":
			intent.discoverConfig = true
		case "--scanner":
			value, next, err := readValue(args, i, arg)
			if err != nil {
				return cliIntent{}, err
			}
			intent.scanners = append(intent.scanners, value)
			i = next
		case "--scanner-result":
			value, next, err := readValue(args, i, arg)
			if err != nil {
				return cliIntent{}, err
			}
			scanner, path, ok := strings.Cut(value, "=")
			if !ok || scanner == "" || path == "" {
				return cliIntent{}, errors.New("Expected --scanner-result value as scanner=path")
			}
			intent.scannerResultPaths[scanner] = path
			i = next
		case "--json":
			intent.json = true
		case "--no-overview":
			intent.noOverview = true
		case "--sandbox-env":
			value, next, err := readValue(args, i, arg)
			if err != nil {
				return cliIntent{}, err
			}
			intent.sandboxEnv = append(intent.sandboxEnv, value)
			i = next
		case "--sandbox-mount":
			value, next, err := readValue(args, i, arg)
			if err != nil {
				return cliIntent{}, err
			}
			mount, err := runner.ParseSandboxMountFlag(value)
			if err != nil {
				return cliIntent{}, err
			}
			intent.sandboxMounts = append(intent.sandboxMounts, SandboxMount(mount))
			i = next
		case "--limit":
			value, next, err := readValue(args, i, arg)
			if err != nil {
				return cliIntent{}, err
			}
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 0 {
				return cliIntent{}, errors.New("Expected --limit value as a non-negative integer")
			}
			intent.limit = parsed
			intent.limitSet = true
			i = next
		case "--offset":
			value, next, err := readValue(args, i, arg)
			if err != nil {
				return cliIntent{}, err
			}
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed < 0 {
				return cliIntent{}, errors.New("Expected --offset value as a non-negative integer")
			}
			intent.offset = parsed
			intent.offsetSet = true
			i = next
		default:
			return cliIntent{}, fmt.Errorf("Unknown argument: %s", arg)
		}
	}
	if intent.configPath != "" && intent.discoverConfig {
		return cliIntent{}, errors.New("--config and --discover-config are mutually exclusive")
	}
	if intent.overview != "" && intent.noOverview {
		return cliIntent{}, errors.New("--overview and --no-overview are mutually exclusive")
	}
	return intent, nil
}

func buildRunnerArgs(intent cliIntent, selected resolvedProfile, profileName string) ([]string, map[string][]byte, error) {
	if !intent.benchmarkSet {
		if intent.split != "" {
			return nil, nil, errors.New("--split requires clawscan benchmark <benchmark-id>")
		}
		if intent.limitSet {
			return nil, nil, errors.New("--limit requires clawscan benchmark <benchmark-id>")
		}
		if intent.offsetSet {
			return nil, nil, errors.New("--offset requires clawscan benchmark <benchmark-id>")
		}
		if intent.predictionsOutput != "" {
			return nil, nil, errors.New("--predictions-output requires clawscan benchmark <benchmark-id>")
		}
		if intent.idsSource != "" {
			return nil, nil, errors.New("--ids requires clawscan benchmark <benchmark-id>")
		}
	}
	if intent.idsSource != "" && (intent.limitSet || intent.offsetSet) {
		return nil, nil, errors.New("--ids is mutually exclusive with --limit and --offset")
	}

	profile := selected.profile
	scanners := profileScannerIDs(profile.Scanners)
	if len(intent.scanners) > 0 {
		scanners = append([]string{}, intent.scanners...)
	}
	if len(scanners) == 0 {
		if profileName == "" {
			return nil, nil, errors.New("At least one --scanner is required")
		}
		return nil, nil, fmt.Errorf("Profile %s must include at least one scanner or use --scanner", profileName)
	}

	scannerResults := map[string]string{}
	for scanner, path := range profile.ScannerResults {
		scannerResults[scanner] = resolveConfigPath(path, selected.configDir)
	}
	for scanner, path := range intent.scannerResultPaths {
		scannerResults[scanner] = path
	}
	// Results for scanners that only run on plugins are attached after parsing
	// (see pluginOnlyScannerResults), because ParseArgs checks results against
	// the skill scanner list.
	for scanner := range pluginOnlyScannerResults(intent, selected) {
		delete(scannerResults, scanner)
	}

	var args []string
	target := intent.target
	if target != "" {
		args = append(args, target)
	}
	if intent.contextPath != "" {
		args = append(args, "--context", intent.contextPath)
	}
	for _, scanner := range scanners {
		args = append(args, "--scanner", scanner)
	}
	for _, scanner := range sortedKeys(scannerResults) {
		args = append(args, "--scanner-result", scanner+"="+scannerResults[scanner])
	}
	output := resolveConfigPath(profile.Output, selected.configDir)
	if intent.outputPath != "" {
		output = intent.outputPath
	}
	if output != "" {
		args = append(args, "--output", output)
	}
	if profile.JSON || intent.json {
		args = append(args, "--json")
	}

	judgeCommand := ""
	if profile.Judge != nil && shouldUseProfileJudge(intent) {
		judgeCommand = resolveJudgePaths(profile.Judge.Command, selected.configDir)
	}
	if intent.judge != "" {
		judgeCommand = intent.judge
	}
	if judgeCommand != "" {
		args = append(args, "--judge", judgeCommand)
	}
	overviewCommand := ""
	// Benchmarks score verdicts only, so they skip the profile's prose
	// overview unless --overview asks for it.
	if profile.Overview != nil && shouldUseProfileJudge(intent) && !intent.benchmarkSet {
		overviewCommand = resolveJudgePaths(profile.Overview.Command, selected.configDir)
	}
	if intent.overview != "" {
		overviewCommand = intent.overview
	}
	if intent.noOverview {
		overviewCommand = ""
	}
	if overviewCommand != "" {
		args = append(args, "--overview", overviewCommand)
	}
	if selected.sandbox.Mode != "" {
		args = append(args, "--sandbox", selected.sandbox.Mode)
	}
	if selected.sandbox.Image != "" {
		args = append(args, "--sandbox-image", selected.sandbox.Image)
	}
	for _, envVar := range selected.sandbox.Env {
		args = append(args, "--sandbox-env", envVar)
	}
	args, err := appendSandboxMountArgs(args, selected.sandbox.Mounts)
	if err != nil {
		return nil, nil, err
	}
	if intent.sandbox != "" {
		args = append(args, "--sandbox", intent.sandbox)
	}
	if intent.sandboxImage != "" {
		args = append(args, "--sandbox-image", intent.sandboxImage)
	}
	for _, envVar := range intent.sandboxEnv {
		args = append(args, "--sandbox-env", envVar)
	}
	args, err = appendSandboxMountArgs(args, intent.sandboxMounts)
	if err != nil {
		return nil, nil, err
	}
	return args, selected.files, nil
}

func appendSandboxMountArgs(args []string, mounts []SandboxMount) ([]string, error) {
	for _, mount := range mounts {
		if !filepath.IsAbs(mount.Path) {
			return nil, fmt.Errorf("sandbox mount path must be absolute: %q", mount.Path)
		}
		if _, err := os.Stat(mount.Path); err != nil {
			return nil, fmt.Errorf("sandbox mount path does not exist: %q", mount.Path)
		}
		value := mount.Path
		if mount.Write {
			value += ":rw"
		}
		args = append(args, "--sandbox-mount", value)
	}
	return args, nil
}

// applyEvidenceOnly carries a profile's evidenceOnly setting to the judge and
// overview it actually runs. Commands supplied with --judge or --overview keep
// the general workspace.
func applyEvidenceOnly(opts *runner.Options, intent cliIntent, profile Profile) {
	if opts.Judge != nil && profile.Judge != nil && profile.Judge.EvidenceOnly && shouldUseProfileJudge(intent) && intent.judge == "" {
		opts.Judge.EvidenceOnly = true
	}
	if opts.Overview != nil && profile.Overview != nil && profile.Overview.EvidenceOnly && shouldUseProfileJudge(intent) && intent.overview == "" {
		opts.Overview.EvidenceOnly = true
	}
}

// applyJudgeInputLimit carries the profile's declared input limit and staged
// review to the profile's own judge command; a --judge override declares
// neither.
func applyJudgeInputLimit(opts *runner.Options, intent cliIntent, selected resolvedProfile) {
	judge := selected.profile.Judge
	if opts.Judge == nil || judge == nil || !shouldUseProfileJudge(intent) || intent.judge != "" {
		return
	}
	if judge.InputLimit != nil {
		opts.Judge.InputLimit = &runner.JudgeInputLimit{MaxChars: judge.InputLimit.MaxChars, MaxEstimatedTokens: judge.InputLimit.MaxEstimatedTokens}
	}
	// Staging is off unless the profile enables it; enable it only after a
	// real-model qualification (see docs/judge.md).
	if judge.StagedReview != nil && judge.StagedReview.Enabled {
		command, err := stagedReviewCommand(judge.Command, *judge.StagedReview)
		if err != nil {
			return
		}
		guard := ""
		if strings.TrimSpace(judge.StagedReview.UsageGuard) != "" {
			guard = " " + judge.StagedReview.UsageGuard
		}
		staged := &runner.StagedReviewOptions{
			Command:                 resolveJudgePaths(command+guard, selected.configDir),
			VerdictCommand:          resolveJudgePaths(judge.Command+guard, selected.configDir),
			VerdictNotes:            resolveConfigPath(judge.StagedReview.VerdictNotes, selected.configDir),
			MaxChunks:               judge.StagedReview.MaxChunks,
			MaxItemsPerChunk:        judge.StagedReview.MaxItemsPerChunk,
			MaxSharedContextPercent: judge.StagedReview.MaxSharedContextPercent,
		}
		if limit := judge.StagedReview.InputLimit; limit != nil {
			staged.InputLimit = &runner.JudgeInputLimit{MaxChars: limit.MaxChars, MaxEstimatedTokens: limit.MaxEstimatedTokens}
		}
		for _, item := range judge.StagedReview.Items {
			spec := runner.StagedItemSpec{
				Scanner:   item.Scanner,
				Path:      item.Path,
				GroupBy:   item.GroupBy,
				Manifest:  append([]string(nil), item.Manifest...),
				ShareKeys: append([]string(nil), item.ShareKeys...),
			}
			for _, rule := range item.FullWhen {
				spec.FullWhen = append(spec.FullWhen, runner.StagedFieldMatch{Path: rule.Path, Values: append([]string(nil), rule.Values...)})
			}
			staged.Items = append(staged.Items, spec)
		}
		opts.Judge.StagedReview = staged
	}
}

func validateJudgeStaging(name string, judge *Judge) error {
	if judge == nil {
		return nil
	}
	if limit := judge.InputLimit; limit != nil {
		if limit.MaxChars < 0 || limit.MaxEstimatedTokens < 0 || (limit.MaxChars == 0 && limit.MaxEstimatedTokens == 0) {
			return fmt.Errorf("Profile %s judge inputLimit must set a positive maxChars or maxEstimatedTokens", name)
		}
	}
	staged := judge.StagedReview
	if staged == nil {
		return nil
	}
	if !judge.EvidenceOnly || judge.InputLimit == nil {
		return fmt.Errorf("Profile %s judge stagedReview requires evidenceOnly: true and an inputLimit", name)
	}
	if strings.TrimSpace(staged.Prompt) == "" || strings.TrimSpace(staged.OutputSchema) == "" {
		return fmt.Errorf("Profile %s judge stagedReview must name its prompt and outputSchema", name)
	}
	if limit := staged.InputLimit; limit != nil && (limit.MaxChars < 0 || limit.MaxEstimatedTokens < 0 || (limit.MaxChars == 0 && limit.MaxEstimatedTokens == 0)) {
		return fmt.Errorf("Profile %s judge stagedReview inputLimit must set a positive maxChars or maxEstimatedTokens", name)
	}
	if strings.ContainsAny(staged.Prompt+staged.OutputSchema+staged.VerdictNotes, "{}") {
		return fmt.Errorf("Profile %s judge stagedReview prompt and outputSchema must be paths", name)
	}
	if _, err := stagedReviewCommand(judge.Command, *staged); err != nil {
		return fmt.Errorf("Profile %s judge stagedReview: %w", name, err)
	}
	// These are ceilings in the runner too; a profile may only lower them.
	if staged.MaxChunks < 0 || staged.MaxChunks > 8 || staged.MaxItemsPerChunk < 0 || staged.MaxItemsPerChunk > 400 || staged.MaxSharedContextPercent < 0 || staged.MaxSharedContextPercent > 25 {
		return fmt.Errorf("Profile %s judge stagedReview limits must be at most maxChunks 8, maxItemsPerChunk 400 and maxSharedContextPercent 25", name)
	}
	seen := map[string]bool{}
	for _, item := range staged.Items {
		if strings.TrimSpace(item.Scanner) == "" || strings.TrimSpace(item.Path) == "" {
			return fmt.Errorf("Profile %s judge stagedReview items need a scanner and a path", name)
		}
		key := item.Scanner + "\x00" + item.Path
		if seen[key] {
			return fmt.Errorf("Profile %s judge stagedReview declares %s %s twice", name, item.Scanner, item.Path)
		}
		seen[key] = true
		paths := append([]string{item.Path, item.GroupBy}, item.Manifest...)
		for _, rule := range item.FullWhen {
			if strings.TrimSpace(rule.Path) == "" || len(rule.Values) == 0 {
				return fmt.Errorf("Profile %s judge stagedReview fullWhen rules need a path and values", name)
			}
			paths = append(paths, rule.Path)
		}
		for _, path := range paths {
			if path != "" && (strings.HasPrefix(path, ".") || strings.HasSuffix(path, ".") || strings.Contains(path, "..")) {
				return fmt.Errorf("Profile %s judge stagedReview path %q is not a dotted path", name, path)
			}
		}
	}
	return nil
}

func shouldUseProfileJudge(intent cliIntent) bool {
	if len(intent.scanners) == 0 {
		return true
	}
	return intent.profile != "" || intent.configPath != ""
}

func resolveConfigPath(path string, configDir string) string {
	if path == "" || configDir == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(configDir, path)
}

func resolveJudgePaths(command string, configDir string) string {
	if configDir == "" || command == "" {
		return command
	}
	return judgePathPlaceholderPattern.ReplaceAllStringFunc(command, func(match string) string {
		parts := judgePathPlaceholderPattern.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		path := strings.TrimSpace(parts[2])
		return "{{ " + parts[1] + ":" + resolveConfigPath(path, configDir) + " }}"
	})
}

// invalidDeclaredEnvName returns the sanitized name of the first declared env
// entry that is not a bare, valid variable name, or "" if all entries are
// valid. It returns only the portion before any "=", never the value, so an
// inline secret (API_TOKEN=sk-live) is not echoed into diagnostics.
func invalidDeclaredEnvName(env []string) string {
	for _, entry := range env {
		if envVarNamePattern.MatchString(entry) {
			continue
		}
		name := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			name = entry[:i]
		}
		name = strings.TrimSpace(name)
		if i := strings.IndexByte(name, ' '); i >= 0 {
			name = name[:i]
		}
		if name == "" {
			return "(empty)"
		}
		return name
	}
	return ""
}

func validateProfile(name string, profile Profile) error {
	if err := runner.ValidateScannerEnvDefaults(profile.ScannerEnvDefaults); err != nil {
		return fmt.Errorf("Profile %s: %w", name, err)
	}
	if err := validateJudgeStaging(name, profile.Judge); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, scanner := range profile.Scanners {
		if scanner.mapping && strings.TrimSpace(scanner.ID) == "" {
			if scanner.custom {
				return fmt.Errorf("User-defined scanner in profile %s must include a non-empty id", name)
			}
			return fmt.Errorf("Scanner object in profile %s must include a non-empty id", name)
		}
		if scanner.mapping && !scanner.custom {
			if !runner.DefaultScannerRegistry().Contains(scanner.ID) {
				return fmt.Errorf("User-defined scanner %s in profile %s must include a non-empty command", scanner.ID, name)
			}
			if len(scanner.Env) > 0 || len(scanner.SecretEnv) > 0 || len(scanner.Targets) > 0 {
				return fmt.Errorf("Built-in scanner reference %s in profile %s accepts only id and gate", scanner.ID, name)
			}
		}
		if scanner.custom && strings.TrimSpace(scanner.ID) == "" {
			return fmt.Errorf("User-defined scanner in profile %s must include a non-empty id", name)
		}
		if scanner.custom && !scannerIDPattern.MatchString(scanner.ID) {
			return fmt.Errorf("User-defined scanner %s in profile %s has invalid id; use lowercase letters, digits, underscores, and hyphens, starting with a letter or digit", scanner.ID, name)
		}
		if scanner.custom && len(scanner.ID) > maxScannerIDLength {
			return fmt.Errorf("User-defined scanner id in profile %s is %d characters; scanner IDs are used as file names and must be at most %d characters", name, len(scanner.ID), maxScannerIDLength)
		}
		if scanner.custom && strings.TrimSpace(scanner.Command) == "" {
			return fmt.Errorf("User-defined scanner %s in profile %s must include a non-empty command", scanner.ID, name)
		}
		if scanner.custom {
			if bad := invalidDeclaredEnvName(scanner.Env); bad != "" {
				return fmt.Errorf("User-defined scanner %s in profile %s has an invalid env entry %q; declare bare variable names and set values in the environment, not inline", scanner.ID, name, bad)
			}
			if bad := invalidDeclaredEnvName(scanner.SecretEnv); bad != "" {
				return fmt.Errorf("User-defined scanner %s in profile %s has an invalid secretEnv entry %q; declare bare variable names and set values in the environment, not inline", scanner.ID, name, bad)
			}
		}
		if scanner.custom {
			allUnquoted, activeCount := scannerTargetPlaceholderState(scanner.Command)
			if !allUnquoted {
				return fmt.Errorf("User-defined scanner %s in profile %s must use {{target}} outside shell quotes", scanner.ID, name)
			}
			if activeCount == 0 {
				return fmt.Errorf("User-defined scanner %s in profile %s must include an active {{target}} placeholder outside shell quotes and comments so the scanner receives the target", scanner.ID, name)
			}
		}
		if scanner.custom && runner.DefaultScannerRegistry().Contains(scanner.ID) {
			return fmt.Errorf("User-defined scanner %s collides with a built-in scanner ID", scanner.ID)
		}
		if scanner.Gate != nil {
			if code, overlaps := overlappingExitCodeRules(scanner.Gate.BlockOnExitCode, scanner.Gate.WarnOnExitCode); overlaps {
				return fmt.Errorf("User-defined scanner %s in profile %s gate blockOnExitCode and warnOnExitCode both claim exit code %d", scanner.ID, name, code)
			}
		}
		for _, target := range scanner.Targets {
			switch target {
			case "skill", "plugin", "template", "url":
			default:
				return fmt.Errorf("User-defined scanner %s in profile %s has unsupported target kind: %s", scanner.ID, name, target)
			}
		}
		if seen[scanner.ID] {
			return fmt.Errorf("Duplicate scanner in profile %s: %s", name, scanner.ID)
		}
		seen[scanner.ID] = true
	}
	pluginSeen := map[string]bool{}
	for _, id := range profile.PluginScanners {
		if !runner.DefaultScannerRegistry().Contains(id) {
			return fmt.Errorf("Profile %s pluginScanners must name built-in scanners; unknown scanner: %s", name, id)
		}
		if !runner.ScannerSupportsPluginTargets(id) {
			return fmt.Errorf("Profile %s pluginScanners lists %s, which does not support plugin targets", name, id)
		}
		if pluginSeen[id] {
			return fmt.Errorf("Duplicate plugin scanner in profile %s: %s", name, id)
		}
		pluginSeen[id] = true
	}
	return nil
}

func overlappingExitCodeRules(block *profileExitCodeRule, warn *profileExitCodeRule) (int, bool) {
	if block == nil || warn == nil {
		return 0, false
	}
	if block.Nonzero && warn.Nonzero {
		return 1, true
	}
	if block.Nonzero {
		for _, code := range warn.Codes {
			if code != 0 {
				return code, true
			}
		}
		return 0, false
	}
	if warn.Nonzero {
		for _, code := range block.Codes {
			if code != 0 {
				return code, true
			}
		}
		return 0, false
	}
	warnCodes := make(map[int]bool, len(warn.Codes))
	for _, code := range warn.Codes {
		warnCodes[code] = true
	}
	for _, code := range block.Codes {
		if warnCodes[code] {
			return code, true
		}
	}
	return 0, false
}

// scannerTargetPlaceholderState reports whether every {{target}} placeholder in
// command sits outside shell quotes (allUnquoted), and how many placeholders are
// active — outside both quotes and comments (activeCount). A command with zero
// active placeholders can complete without ever receiving the target.
func scannerTargetPlaceholderState(command string) (allUnquoted bool, activeCount int) {
	allUnquoted = true
	matches := scannerTargetPlaceholderPattern.FindAllStringIndex(command, -1)
	matchIndex := 0
	quote := byte(0)
	escaped := false
	comment := false
	for index := 0; index < len(command); index++ {
		if matchIndex < len(matches) && index == matches[matchIndex][0] {
			if !comment {
				if quote != 0 {
					allUnquoted = false
				} else {
					activeCount++
				}
			}
			index = matches[matchIndex][1] - 1
			matchIndex++
			continue
		}
		character := command[index]
		if comment {
			if character == '\n' {
				comment = false
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if character == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote == 0 {
			if character == '#' && shellCommentCanStart(command, index) {
				comment = true
				continue
			}
			switch character {
			case '\'', '"', '`':
				quote = character
			}
		} else if character == quote {
			quote = 0
		}
	}
	return allUnquoted, activeCount
}

func shellCommentCanStart(command string, index int) bool {
	if index == 0 {
		return true
	}
	switch command[index-1] {
	case ' ', '\t', '\r', '\n', ';', '|', '&', '(', ')':
		return true
	default:
		return false
	}
}

func unknownProfileError(profile string, available []string) error {
	return fmt.Errorf("Unknown profile: %s (available: %s)", profile, strings.Join(available, ", "))
}

func unknownScannerInProfileError(profile string, scanner string) error {
	return fmt.Errorf("Profile %s references unknown scanner: %s", profile, scanner)
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func dedupeStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func readValue(args []string, index int, flag string) (string, int, error) {
	next := index + 1
	if next >= len(args) || args[next] == "" || strings.HasPrefix(args[next], "--") {
		return "", index, fmt.Errorf("Expected value after %s", flag)
	}
	return args[next], next, nil
}

// pluginOnlyScannerResults returns --scanner-result paths (and profile
// scannerResults) for scanners listed only in the profile's pluginScanners.
// An explicit --scanner list replaces pluginScanners, so it has none.
func pluginOnlyScannerResults(intent cliIntent, selected resolvedProfile) map[string]string {
	if len(intent.scanners) > 0 || len(selected.profile.PluginScanners) == 0 {
		return nil
	}
	skill := map[string]bool{}
	for _, id := range profileScannerIDs(selected.profile.Scanners) {
		skill[id] = true
	}
	results := map[string]string{}
	for _, id := range selected.profile.PluginScanners {
		if skill[id] {
			continue
		}
		if path, ok := selected.profile.ScannerResults[id]; ok {
			results[id] = resolveConfigPath(path, selected.configDir)
		}
		if path, ok := intent.scannerResultPaths[id]; ok {
			results[id] = path
		}
	}
	return results
}

func attachPluginOnlyScannerResults(opts *runner.Options, intent cliIntent, selected resolvedProfile) {
	results := pluginOnlyScannerResults(intent, selected)
	if len(results) == 0 {
		return
	}
	if opts.ScannerResultPaths == nil {
		opts.ScannerResultPaths = map[string]string{}
	}
	for id, path := range results {
		opts.ScannerResultPaths[id] = path
	}
}
