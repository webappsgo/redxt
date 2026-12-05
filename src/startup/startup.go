// Package startup implements the server startup sequence defined in
// AI.md PART 8 "Server Startup Sequence". It owns the ordering of the
// phases — immediate-exit flags, path resolution, directory creation,
// logging, the PID file, configuration, and the database — and the
// matching teardown, so that main stays a thin entry point.
//
// Each subsystem's own package holds its logic; this package only
// decides when it starts and when it stops. That includes the HTTP
// server (PART 14), the scheduler (PART 19), GeoIP (PART 20), backups
// (PART 22), the service account and privilege drop (PART 24), and the
// Tor and I2P overlay networks (PART 32).
package startup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/cache"
	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/common/banner"
	"github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/daemon"
	"github.com/webappsgo/redxt/src/database"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/geoip"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/metrics"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/overlay"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/pidfile"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server"
	serverbanner "github.com/webappsgo/redxt/src/server/banner"
	"github.com/webappsgo/redxt/src/server/middleware"
	signals "github.com/webappsgo/redxt/src/signal"
	"github.com/webappsgo/redxt/src/ssl"
	svcmgr "github.com/webappsgo/redxt/src/svcmgr"
	"github.com/webappsgo/redxt/src/update"
	"github.com/webappsgo/redxt/src/urlvars"
)

// Exit codes follow AI.md PART 8 and sysexits: clean exit, runtime failure,
// command-line usage failure, unavailable host capability, or restart.
const (
	// ExitOK reports a clean exit.
	ExitOK = 0
	// ExitFailure reports a startup or runtime failure.
	ExitFailure = 1
	// ExitUsage reports an unusable command line.
	ExitUsage = 2
	// ExitUnavailable reports a missing host capability required by the command.
	ExitUnavailable = 69
	// ExitRestart asks a supervising service manager to restart the server.
	ExitRestart = 75
)

var ErrDaemonized = errors.New("startup: daemon started")

// readyHook is called once the sequence has completed step 20 and is
// about to block in step 21. It is the single point at which a caller
// inside this package can observe readiness; tests replace it so they
// can drive the main loop deterministically instead of guessing how
// long startup takes.
var readyHook = func(*Server) {}

var startupPrivilegeLifecycleEnabled = true

var daemonizeProcess = func() (int, error) { return daemon.Daemonize(daemon.Options{}) }
var serviceManagerDetector = daemon.DetectServiceManager
var daemonChildDetector = daemon.IsChild

// IO carries the process streams so the sequence can be driven under
// test without touching the real stdout and stderr.
type IO struct {
	Out io.Writer
	Err io.Writer
}

// Server is a started server: every subsystem the sequence brought up,
// held so that Shutdown can take them back down in reverse order.
type Server struct {
	// Paths are the locations resolved once in step 7.
	Paths paths.Paths
	// Config is the loaded configuration.
	Config *config.Config
	// Mode is the resolved application mode.
	Mode mode.State
	// Log is the configured logger.
	Log *logging.Logger
	// ServerDB holds the operational tables.
	ServerDB *database.DB
	// UsersDB holds the identity tables.
	UsersDB *database.DB
	// FirstRun reports whether this run created the configuration.
	FirstRun bool
	// SetupToken is the one-time first-run token. It is empty on every
	// subsequent run and is never persisted in plaintext.
	SetupToken string
	// Started is the instant the sequence began, which the health
	// document (PART 13) reports as the process uptime.
	Started                time.Time
	serviceIdentity        svcmgr.Identity
	systemPrivilegeMode    bool
	privilegedListeners    privilegedListeners
	earlySettings          config.StartupSettings
	updateCandidate        bool
	updateAttemptedVersion string
	updatePreviousVersion  string
	stagedUpdateWarning    bool
	updateWatchdog         *time.Timer
	// HTTP is the listener set from PART 14, held so shutdown can drain
	// it before the databases behind it close.
	HTTP *server.Server
	// DNS is the Do53 UDP/TCP service backed by verified authoritative zones.
	DNS *dnsservice.Service
	// DoT serves the same authoritative zone data through the shared TLS manager.
	DoT *dnsservice.DoTService
	// DoQ serves the same authoritative zone data over QUIC using the shared TLS manager.
	DoQ *dnsservice.DoQService
	// DNSQuery is the shared authoritative engine for Do53 and encrypted DNS transports.
	DNSQuery *dnsservice.Authoritative
	// SSL is the certificate manager from PART 15. It is nil when no
	// HTTPS listener is configured, and the scheduler's daily renewal
	// check reads it once PART 19 is wired in.
	SSL *ssl.Manager
	// URLVars resolves the request-facing URL variables and the client
	// address the middleware chain keys on.
	URLVars *urlvars.Resolver
	// Metrics is the PART 21 registry every HTTP request, task run, and
	// database pool reports to. It is always non-nil; PART 21's
	// per-service bearer tokens gate who can read it, not whether it
	// exists.
	Metrics *metrics.Registry
	// MetricsLoki backs the PART 21 loki metrics service with a bounded
	// window of recent log lines.
	MetricsLoki *metrics.LokiBuffer
	// GeoIP is the always-on PART 20 lookup service.
	GeoIP             *geoip.Service
	geoIPUpdateCancel context.CancelFunc
	geoIPUpdateWG     sync.WaitGroup
	// Blocklists is the immutable last-good request-filter snapshot manager.
	Blocklists            *blocklist.Manager
	blocklistSources      []blocklist.Source
	blocklistMu           sync.RWMutex
	blocklistUpdateCancel context.CancelFunc
	blocklistUpdateWG     sync.WaitGroup
	// Backup is the PART 22 backup service. It is always non-nil once the
	// databases are open, because the scheduler's daily and hourly tasks
	// and the admin panel both drive it.
	Backup                 *backup.Service
	healthCache            cache.Cache
	healthCacheUnavailable atomic.Bool
	firstRunOperatorToken  string
	// Tor is the PART 32.1 hidden service, required and auto-enabled
	// whenever a Tor binary is found. It is nil only when no Tor binary
	// exists on the host.
	Tor *overlay.TorManager
	// I2P is the PART 32.2 eepsite. It is nil unless the resolved
	// server.i2p.enabled setting is true.
	I2P *overlay.I2PManager
	// overlayMu protects the manager pointers and lifecycle states because
	// overlay bootstrap runs after HTTP begins serving health requests.
	overlayMu     sync.RWMutex
	torState      string
	i2pState      string
	overlayCancel context.CancelFunc
	overlayWG     sync.WaitGroup
	securityMu    sync.Mutex
	// scheduler is the PART 19 internal task runner, held so Shutdown
	// can drain it before the databases it writes to close.
	scheduler *scheduler.Scheduler
	// restoreRequested queues a verified restore to run after listeners
	// and database handles have been shut down.
	restoreRequested chan func() error
	// restartRequested asks Run to drain the server and exit with EX_TEMPFAIL.
	restartRequested chan struct{}

	// pidPath is the PID file to remove on shutdown. It is empty when
	// no PID file was written, which is always the case in a container.
	pidPath string
	// forceColor is the parsed --color flag: nil for auto-detection.
	forceColor *bool
	// shuttingDown reports that teardown has begun, so the health
	// document answers "shutting_down" while connections drain.
	shuttingDown bool
	// healthSnapshot is refreshed by the internal scheduler; request
	// handlers only read this cached value.
	healthSnapshotMu     sync.RWMutex
	healthSnapshot       server.HealthSnapshot
	healthRequestFlushMu sync.Mutex
	// databaseMaintenance keeps health available after database startup fails.
	databaseMaintenance atomic.Bool
	// rateLimitFallback reports when local counters are enforcing limits
	// because the primary counter store is unavailable.
	rateLimitFallback      atomic.Bool
	rateLimitMemory        *middleware.MemoryStore
	rateLimitSQL           *middleware.SQLStore
	rateLimitFlushCancel   context.CancelFunc
	rateLimitFlushWG       sync.WaitGroup
	maintenanceMu          sync.RWMutex
	maintenanceSince       time.Time
	maintenanceAttempt     time.Time
	maintenanceAttempts    int
	maintenanceNextAttempt *time.Time
	maintenanceExhausted   bool
	maintenanceCancel      context.CancelFunc
	maintenanceWG          sync.WaitGroup
	// acmeCancel stops a first-issuance attempt still in flight, and
	// acmeWG waits for it, so no goroutine outlives shutdown.
	acmeCancel context.CancelFunc
	acmeWG     sync.WaitGroup
}

// Run executes the whole sequence and blocks until a shutdown signal
// arrives. It returns the process exit code.
func Run(ctx context.Context, args []string, streams IO) int {
	name := cli.BinaryName()

	// Step 1: parse the command line.
	opts, err := cli.Parse(name, args, streams.Err)
	if err != nil {
		// The flag package has already reported the problem and the
		// usage text through streams.Err.
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}

	// Step 2: immediate-exit flags, handled before anything starts.
	if code, done := handleImmediate(ctx, opts, name, streams); done {
		return code
	}

	server, err := Start(ctx, opts, streams)
	if err != nil {
		if errors.Is(err, ErrDaemonized) {
			return ExitOK
		}
		if errors.Is(err, update.ErrRestartRequired) {
			return ExitRestart
		}
		if errors.Is(err, svcmgr.ErrSystemUserToolsUnavailable) {
			return ExitUnavailable
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: %v\n", name, err)
		return ExitFailure
	}

	// Step 19: signal handlers, registered only once the server is up
	// so that a signal can never race a half-built subsystem.
	listener := signals.Listen(signals.Handlers{
		Shutdown:   func(context.Context) {},
		ReopenLogs: func() { server.reopenLogs() },
		DumpStatus: func() { server.dumpStatus() },
	})
	defer listener.Stop()

	// Step 20: the startup banner and the startup log lines.
	server.announce(streams)
	readyHook(server)

	// Step 21: block until a shutdown signal or a cancelled context.
	var dnsErrors <-chan error
	if server.DNS != nil {
		dnsErrors = server.DNS.Errors
	}
	var dotErrors <-chan error
	if server.DoT != nil {
		dotErrors = server.DoT.Errors
	}
	var doqErrors <-chan error
	if server.DoQ != nil {
		doqErrors = server.DoQ.Errors
	}
	var restoreAction func() error
	updateRestart := false
	select {
	case <-listener.Done():
		server.Log.Infof("Received %s, shutting down", listener.Signal())
	case err := <-dnsErrors:
		server.Log.Errorf("DNS listener stopped: %v", err)
		if shutdownErr := server.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, shutdownErr)
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: DNS listener stopped: %v\n", name, err)
		return ExitFailure
	case err := <-dotErrors:
		server.Log.Errorf("DoT listener stopped: %v", err)
		if shutdownErr := server.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, shutdownErr)
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: DoT listener stopped: %v\n", name, err)
		return ExitFailure
	case err := <-doqErrors:
		server.Log.Errorf("DoQ listener stopped: %v", err)
		if shutdownErr := server.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, shutdownErr)
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: DoQ listener stopped: %v\n", name, err)
		return ExitFailure
	case <-ctx.Done():
		server.Log.Infof("Context cancelled, shutting down")
	case restoreAction = <-server.restoreRequested:
		server.Log.Infof("Verified restore queued; shutting down before replacing server files")
	case <-server.restartRequested:
		updateRestart = true
		server.Log.Infof("Verified update staged; shutting down for supervised restart")
	}
	if restoreAction == nil {
		select {
		case restoreAction = <-server.restoreRequested:
		default:
		}
	}

	if err := server.shutdownWithRestore(restoreAction); err != nil {
		_, _ = fmt.Fprintf(streams.Err, "%s: %v\n", name, err)
		return ExitFailure
	}
	if !updateRestart {
		select {
		case <-server.restartRequested:
			updateRestart = true
		default:
		}
	}
	if restoreAction != nil {
		return ExitRestart
	}
	if updateRestart {
		return ExitRestart
	}
	return ExitOK
}

// handleImmediate runs the PHASE 1 flags that print and exit without
// starting anything. The second return value reports whether the
// process is finished.
func handleImmediate(ctx context.Context, opts *cli.Options, name string, streams IO) (int, bool) {
	switch {
	case opts.Help:
		_, _ = fmt.Fprint(streams.Out, cli.Help(name))
		return ExitOK, true
	case opts.Version:
		_, _ = fmt.Fprintln(streams.Out, version.String(name))
		return ExitOK, true
	case opts.Shell != "":
		return cli.RunShell(opts.Shell, opts.ShellName, name, streams.Out, streams.Err), true
	case opts.Status:
		return statusCommand(ctx, opts, streams), true
	case opts.Update != "":
		return updateCommand(ctx, opts, name, streams), true
	case opts.Service != "":
		return serviceCommand(opts, name, streams), true
	case opts.Maintenance != "":
		return maintenanceCommand(ctx, opts, name, streams), true
	}
	return ExitOK, false
}

// statusCommand resolves just enough configuration to find the running
// server, then hands over to the health client. It never starts a
// subsystem and never writes to a log file.
func statusCommand(ctx context.Context, opts *cli.Options, streams IO) int {
	resolved := paths.ResolveWith(overridesFrom(opts))
	cfg, err := config.Load(resolved)
	if err != nil {
		_, _ = fmt.Fprintf(streams.Err, "status: %v\n", err)
		return ExitFailure
	}

	target := cli.StatusOptions{
		Address: cfg.Server.Listen,
		Port:    cfg.Server.Port,
		BaseURL: cfg.Server.BaseURL,
	}
	if opts.Address != "" {
		target.Address = opts.Address
	}
	if ports, err := opts.Ports(); err == nil && len(ports) > 0 {
		target.Port = ports[0]
	}
	if opts.BaseURL != "" {
		target.BaseURL = opts.BaseURL
	}
	code := cli.Status(ctx, target, streams.Out, streams.Err)
	printUpdateCheckStatus(ctx, streams, resolved, cfg.Server.Database)
	return code
}

// Start executes steps 6 through 15 and returns the running server. On
// failure it unwinds whatever it already brought up, so a caller never
// inherits a half-started process.
func Start(ctx context.Context, opts *cli.Options, streams IO) (*Server, error) {
	// Step 6: run context. The privilege level is locked the moment the
	// paths package initializes, before anything can drop privileges.
	s := &Server{
		Started:          time.Now(),
		restoreRequested: make(chan func() error, 1),
		restartRequested: make(chan struct{}, 1),
	}

	// Step 7: resolve every path once, CLI flag over environment
	// variable over OS default.
	s.Paths = paths.ResolveWith(overridesFrom(opts))
	s.systemPrivilegeMode = startupPrivilegeLifecycleEnabled && paths.StartedElevated() && runtime.GOOS != "windows"

	cliPorts, err := opts.Ports()
	if err != nil {
		return nil, err
	}
	currentBinary, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("update: resolve running binary: %w", err)
	}
	currentBinary, err = filepath.EvalSymlinks(currentBinary)
	if err != nil {
		return nil, fmt.Errorf("update: resolve running binary: %w", err)
	}
	pending, err := update.ProcessPendingUpdate(currentBinary, s.Paths.Data, version.Version(), paths.StartedElevated())
	if err != nil {
		return nil, err
	}
	if s.systemPrivilegeMode {
		identity, identityErr := ensureServiceIdentity(s.Paths)
		if identityErr != nil {
			return nil, identityErr
		}
		s.serviceIdentity = identity
	}
	if s.systemPrivilegeMode && !pending.Candidate && !pending.RolledBack {
		applyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		applied, applyErr := update.NewClient().ApplyStagedUpdate(applyCtx, s.Paths.Data, currentBinary, version.Version(), int(s.serviceIdentity.UID))
		cancel()
		if applyErr != nil {
			s.stagedUpdateWarning = true
		} else if applied {
			if err := update.RestartSelf(); err != nil {
				restoreErr := update.RollbackPendingUpdate(currentBinary, s.Paths.Data)
				return nil, errors.Join(fmt.Errorf("update: restart verified candidate: %w", err), restoreErr)
			}
		}
	}

	// Steps 8b and 9 create the directory tree only after a root-started
	// process has created its service identity without creating its home.
	if err := paths.EnsureAll(s.Paths); err != nil {
		return nil, err
	}
	if s.systemPrivilegeMode && !pidfile.IsContainer() {
		if err := paths.EnsurePIDFile(s.Paths.PIDFile, paths.DirMode()); err != nil {
			return nil, err
		}
	}
	var privilegeWarnings []string
	var permissionRepairs []string
	if runtime.GOOS != "windows" {
		if err := paths.RepairAllPermissions(s.Paths, paths.PermissionRepairOptions{
			OnRepair: func(path string, oldMode, newMode os.FileMode) {
				permissionRepairs = append(permissionRepairs, fmt.Sprintf("repaired permissions for %s: %04o -> %04o", path, oldMode.Perm(), newMode.Perm()))
			},
			OnWarning: func(path string, fileMode os.FileMode, err error) {
				privilegeWarnings = append(privilegeWarnings, fmt.Sprintf("could not repair permissions for %s (mode %04o): %v", path, fileMode.Perm(), err))
			},
		}); err != nil {
			return nil, err
		}
	}
	if s.systemPrivilegeMode {
		warn := func(format string, values ...any) {
			privilegeWarnings = append(privilegeWarnings, fmt.Sprintf(format, values...))
		}
		if err := chownStartupPaths(s.Paths, s.serviceIdentity, warn); err != nil {
			return nil, err
		}
	}

	// Read the persisted mode only after the path permission repair so
	// server.yml is never consulted before its private mode is enforced.
	s.Mode = mode.Resolve(resolveModeSource(opts.Mode, s.Paths), opts.DebugFlag())

	s.earlySettings = config.PeekStartupSettings(s.Paths, cliPorts, opts.Address)
	if !s.systemPrivilegeMode && !pidfile.IsContainer() && s.earlySettings.PIDFile {
		if err := paths.EnsurePIDFile(s.Paths.PIDFile, paths.DirMode()); err != nil {
			return nil, err
		}
	}
	if runtime.GOOS == "windows" {
		if opts.Daemon {
			_, _ = fmt.Fprintln(streams.Err, "--daemon is ignored on Windows; continuing in the foreground")
		}
	} else if !pending.RolledBack && serviceManagerDetector() == "manual" && !daemonChildDetector() && (opts.Daemon || s.earlySettings.Daemonize) {
		pid, err := daemonizeProcess()
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(streams.Out, "Daemon started with PID %d\n", pid)
		return nil, ErrDaemonized
	}

	// A first run is decided before the configuration is loaded,
	// because Load itself creates the file it would be tested for.
	s.FirstRun = !fileExists(s.Paths.ConfigFile)

	colorFlag, err := color.ParseColorFlag(opts.Color)
	if err != nil {
		return nil, err
	}
	s.forceColor = colorFlag
	environmentColor, _ := color.ParseOutputColor(os.Getenv("REDXT_OUTPUT_COLOR"))
	useColor := color.ColorEnabledWithConfig(colorFlag, environmentColor)

	// Step 10: bring logging up on the defaults so that every later
	// step has somewhere to report a failure.
	defaults := config.DefaultConfig()
	logger, err := logging.New(defaults.Server.Logs, s.Paths.Logs, logging.Options{
		Debug:        s.Mode.Debug,
		Console:      streams.Out,
		ConsoleColor: useColor,
		Version:      version.Version(),
	})
	if err != nil {
		return nil, err
	}
	s.Log = logger
	s.Log.Infof("Server starting, version %s", version.Version())
	if s.stagedUpdateWarning {
		s.Log.Audit(logging.AuditEntry{
			Event: "update.failed", Category: logging.CategoryServer,
			Severity: logging.SeverityError,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
			Details:  map[string]any{"failure_stage": "staged_verification", "reason": "staged release could not be verified or installed"},
			Result:   logging.ResultFailure,
		})
		s.Log.Errorf("Staged update could not be verified or installed; continuing with the current release")
	}
	for _, warning := range privilegeWarnings {
		s.Log.Warnf("%s", warning)
	}
	for _, repair := range permissionRepairs {
		s.Log.Infof("%s", repair)
	}

	// Steps 11 and 12: the PID file. Containers get none at all — the
	// runtime supervises the process and a namespace-local PID is wrong
	// when read from outside the namespace.
	if err := s.writePIDFile(); err != nil {
		return nil, s.unwind(err)
	}
	if pending.Finalized {
		s.Log.Audit(logging.AuditEntry{
			Event: "update.installed", Category: logging.CategoryServer,
			Severity: logging.SeverityInfo,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
			Details:  map[string]any{"previous_version": pending.PreviousVersion, "new_version": pending.AttemptedVersion},
			Result:   logging.ResultSuccess,
		})
	}
	if pending.RolledBack {
		s.Log.Audit(logging.AuditEntry{
			Event: "update.rollback_started", Category: logging.CategoryServer,
			Severity: logging.SeverityWarn,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
			Details:  map[string]any{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness", "reason": "candidate did not reach readiness"},
			Result:   logging.ResultSuccess,
		})
		s.Log.Audit(logging.AuditEntry{
			Event: "update.rolled_back", Category: logging.CategoryServer,
			Severity: logging.SeverityWarn,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
			Details:  map[string]any{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness", "reason": "candidate did not reach readiness"},
			Result:   logging.ResultSuccess,
		})
		return nil, s.unwind(update.ErrRestartRequired)
	}
	if pending.Candidate {
		s.updateCandidate = true
		s.updateAttemptedVersion = pending.AttemptedVersion
		s.updatePreviousVersion = pending.PreviousVersion
		s.updateWatchdog = time.AfterFunc(60*time.Second, func() {
			if s.Log != nil {
				s.Log.Errorf("Update candidate %s did not reach readiness within 60 seconds", s.updateAttemptedVersion)
			}
			os.Exit(ExitFailure)
		})
	}
	if s.earlySettings.Listen == "::" && !supportsIPv6Listener() {
		s.earlySettings.Listen = "0.0.0.0"
		s.Log.Warnf("IPv6 listener is unavailable; using IPv4 address 0.0.0.0")
	}
	if s.systemPrivilegeMode {
		listeners, bindErr := bindPrivilegedListeners(s.earlySettings.ListenerConfig())
		if bindErr != nil {
			return nil, s.unwind(bindErr)
		}
		s.privilegedListeners = listeners
	}

	// Step 13: load the configuration. An invalid value is replaced
	// with its default and warned about; it never fails startup.
	cfg, err := config.LoadWithPortFallback(s.Paths, s.earlySettings.HTTPPort)
	if err != nil {
		return nil, s.unwind(err)
	}
	applyCLIOverrides(cfg, opts)
	s.earlySettings.Apply(cfg)
	configuredColor, colorErr := color.ParseOutputColor(cfg.Server.Output.Color)
	if colorErr != nil {
		return nil, s.unwind(colorErr)
	}
	useColor = color.ColorEnabledWithConfig(colorFlag, configuredColor)
	classifyHTTPListener(cfg, &s.privilegedListeners)
	s.Config = cfg
	s.initHealthCache()
	for _, warning := range cfg.Warnings() {
		s.Log.Warnf("%s", warning)
	}
	for _, startupError := range cfg.StartupErrors() {
		s.Log.Errorf("%s", startupError)
	}
	s.registerCredentialHealth(cfg)

	// The at-rest encryption key is provisioned before anything that
	// stores a recoverable secret opens. It is generated once and kept,
	// because a key that changed between runs would leave every value
	// written under the old one unreadable.
	var generatedSecrets []string
	if cfg.SecretsUnavailable() {
		line := cfg.SecretsErrorLine()
		if line > 0 {
			s.Log.Errorf("Secrets file %s line %d is unreadable; its secrets are unavailable", cfg.SecretsFile(), line)
		} else {
			s.Log.Errorf("Secrets file %s is unreadable; its secrets are unavailable", cfg.SecretsFile())
		}
	} else {
		created, err := config.EnsureEncryptionKey(cfg, security.GenerateEncryptionKey)
		if err != nil {
			return nil, s.unwind(err)
		}
		if created {
			generatedSecrets = append(generatedSecrets, "server.security.encryption_key")
			s.Log.Infof("Generated the server encryption key")
		}
		tokenCreated, err := config.EnsureOperatorToken(cfg, func() (string, error) {
			return security.GenerateToken(security.PrefixAdmin)
		})
		if err != nil {
			return nil, s.unwind(err)
		}
		if tokenCreated {
			generatedSecrets = append(generatedSecrets, "server.token")
			s.firstRunOperatorToken = cfg.Server.Token
		}
		metricSecrets, err := config.EnsureMetricsTokens(cfg, func() (string, error) {
			random, generateErr := security.RandomString(security.RandomLength)
			if generateErr != nil {
				return "", generateErr
			}
			return "mtr_" + random, nil
		})
		if err != nil {
			return nil, s.unwind(err)
		}
		generatedSecrets = append(generatedSecrets, metricSecrets...)
		webhookSecrets, err := config.EnsureContactWebhookSecrets(cfg, security.GenerateEncryptionKey)
		if err != nil {
			return nil, s.unwind(err)
		}
		generatedSecrets = append(generatedSecrets, webhookSecrets...)
		if len(generatedSecrets) > 0 {
			if err = cfg.Save(); err != nil {
				return nil, s.unwind(err)
			}
		}
	}

	// Step 14: rebuild logging from the loaded configuration.
	if err := s.reconfigureLogging(streams, useColor); err != nil {
		return nil, s.unwind(err)
	}
	for _, key := range generatedSecrets {
		s.Log.Audit(logging.AuditEntry{
			Event:    "config.secret_generated",
			Category: logging.CategoryConfiguration,
			Severity: logging.SeverityInfo,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
			Details:  map[string]any{"name": key},
			Result:   logging.ResultSuccess,
		})
	}
	if s.systemPrivilegeMode {
		if err := chownStartupPaths(s.Paths, s.serviceIdentity, s.Log.Warnf); err != nil {
			return nil, s.unwind(err)
		}
		if err := svcmgr.DropPrivileges(s.serviceIdentity.UID, s.serviceIdentity.GID); err != nil {
			return nil, s.unwind(err)
		}
		s.verifyBackupDirectory()
	}

	// Step 15: open both databases and converge their schemas.
	if err := s.openDatabases(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, s.unwind(ctx.Err())
		}
		s.enterDatabaseMaintenance()
		s.Log.Errorf("Database initialization failed; starting in maintenance mode: %v", err)
	} else if err := s.startDNS(); err != nil {
		return nil, s.unwind(err)
	}

	// Step 16: the PART 21 metrics registry, so every subsystem started
	// after this point (the scheduler, then the HTTP middleware chain)
	// has somewhere to report to.
	s.startMetrics()

	// GeoIP comes up before the listeners because middleware captures its
	// lookup function by value. Missing datasets trigger a bounded
	// background first-run update and never fail server startup.
	s.startGeoIP(ctx)
	// Load blocklist last-good copies before constructing the middleware.
	// Missing sources refresh asynchronously and do not delay readiness.
	s.startBlocklists(ctx)

	// The PART 22 backup service needs both databases and nothing else,
	// and both the scheduler's backup tasks and the admin panel drive it.
	if s.ServerDB != nil && s.UsersDB != nil {
		s.startBackup()
	}

	// Step 18: the listeners, the middleware chain, and the certificate
	// manager (PART 14 and PART 15).
	if err := s.startHTTP(ctx); err != nil {
		return nil, s.unwind(err)
	}
	s.configureSMTP(ctx)

	// The PART 32 overlay networks attach to the running HTTP server,
	// because each forwards to a dedicated loopback listener that serves
	// the same router.
	s.startOverlays(ctx)

	// Step 17 (attached after HTTP so ssl_renewal can find s.SSL, and
	// after the overlays so tor_health and i2p_health have a running
	// service to check): the PART 19 internal scheduler.
	if err := s.startScheduler(ctx); err != nil {
		return nil, s.unwind(err)
	}

	if s.FirstRun && s.ServerDB != nil {
		token, err := s.ensureSetupToken(ctx)
		if err != nil {
			return nil, s.unwind(err)
		}
		s.SetupToken = token
	}
	if s.databaseMaintenance.Load() {
		s.startDatabaseSelfHealing(ctx)
	}
	if s.updateCandidate {
		readinessCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.HTTP.CheckReadiness(readinessCtx)
		cancel()
		if err != nil {
			return nil, s.unwind(fmt.Errorf("update candidate readiness check failed: %w", err))
		}
		if err := update.WriteReadyMarker(s.Paths.Data, s.updateAttemptedVersion); err != nil {
			return nil, s.unwind(err)
		}
		if s.updateWatchdog != nil {
			s.updateWatchdog.Stop()
			s.updateWatchdog = nil
		}
		s.Log.Infof("Update candidate %s reached readiness", s.updateAttemptedVersion)
	}

	return s, nil
}

// writePIDFile performs steps 11 and 12.
func (s *Server) writePIDFile() error {
	if pidfile.IsContainer() || runtime.GOOS == "windows" || !s.earlySettings.PIDFile {
		if pidfile.IsContainer() || runtime.GOOS == "windows" {
			s.Log.Infof("PID file is not used in this runtime")
		}
		return nil
	}
	if err := pidfile.Write(s.Paths.PIDFile); err != nil {
		return err
	}
	s.pidPath = s.Paths.PIDFile
	return nil
}

// reconfigureLogging performs step 14. The bootstrap logger is closed
// only once its replacement is open, so no window exists in which a
// failure has nowhere to be reported.
func (s *Server) reconfigureLogging(streams IO, useColor bool) error {
	replacement, err := logging.New(s.Config.Server.Logs, s.Paths.Logs, logging.Options{
		Debug:        s.Mode.Debug,
		Console:      streams.Out,
		ConsoleColor: useColor,
		Version:      version.Version(),
	})
	if err != nil {
		return err
	}

	previous := s.Log
	s.Log = replacement
	return previous.Close()
}

// openDatabases performs step 15.
func (s *Server) openDatabases(ctx context.Context) error {
	serverDB, err := database.OpenServer(s.Config.Server.Database, s.Paths.DB)
	if err != nil {
		return err
	}
	s.ServerDB = serverDB
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		return err
	}

	usersDB, err := database.OpenUsers(s.Config.Server.Database, s.Paths.DB)
	if err != nil {
		return err
	}
	s.UsersDB = usersDB
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		return err
	}
	if _, _, err := database.EnsureSecret(ctx, serverDB, security.SecretInstallation, security.GenerateSecret); err != nil {
		return fmt.Errorf("initialize installation secret: %w", err)
	}
	for _, name := range []string{security.SecretCookieSigning, security.SecretCSRF} {
		if _, _, err := database.EnsureSecret(ctx, serverDB, name, security.GenerateSecret); err != nil {
			return fmt.Errorf("initialize %s: %w", name, err)
		}
	}
	if err := s.recoverSecurityPGP(ctx); err != nil {
		return fmt.Errorf("recover security key rotation: %w", err)
	}

	s.Log.Infof("Database ready (driver %s)", serverDB.Driver())
	return nil
}

// ensureSetupToken generates the one-time first-run token. Only its
// hash reaches the database, and the plaintext is returned for a single
// console line — it is never logged.
func (s *Server) ensureSetupToken(ctx context.Context) (string, error) {
	token, err := security.GenerateSetupToken()
	if err != nil {
		return "", err
	}

	stored, _, err := database.EnsureSecret(ctx, s.ServerDB, security.SecretSetupToken, func() (string, error) {
		return security.HashToken(token), nil
	})
	if err != nil {
		return "", err
	}

	// A token already present means an earlier first run created one
	// that was never consumed; that token cannot be recovered from its
	// hash, so nothing is displayed.
	if stored != security.HashToken(token) {
		return "", nil
	}
	return token, nil
}

// announce performs step 20.
func (s *Server) announce(streams IO) {
	urls := s.listenURLs()
	setupToken := ""
	if s.SetupToken != "" && interactiveOperatorTTY(streams) {
		setupToken = s.SetupToken
	}
	banner.Print(serverbanner.Build(s.serverBannerInfo(streams.Out)))
	if setupToken != "" {
		logging.ConsoleMu.Lock()
		_, _ = fmt.Fprintf(streams.Out, "Setup token: %s\n", setupToken)
		logging.ConsoleMu.Unlock()
	}
	s.SetupToken = ""
	if s.firstRunOperatorToken != "" {
		logging.ConsoleMu.Lock()
		_, _ = fmt.Fprintf(streams.Out, "Operator token: %s\n", s.firstRunOperatorToken)
		logging.ConsoleMu.Unlock()
		s.firstRunOperatorToken = ""
	}

	for _, url := range urls {
		s.Log.Infof("Listening on %s", url)
	}
	s.Log.Infof("Mode: %s", s.Mode.Mode)
}

func interactiveOperatorTTY(streams IO) bool {
	stdout, ok := streams.Out.(*os.File)
	if !ok || stdout != os.Stdout {
		return false
	}
	stdoutInfo, err := stdout.Stat()
	if err != nil || stdoutInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	stdinInfo, err := os.Stdin.Stat()
	return err == nil && stdinInfo.Mode()&os.ModeCharDevice != 0
}

// reopenLogs backs SIGUSR1.
func (s *Server) reopenLogs() {
	if err := s.Log.Reopen(); err != nil {
		s.Log.Errorf("Reopening log files: %v", err)
		return
	}
	s.Log.Status("Log files reopened")
}

// dumpStatus backs SIGUSR2. Every value it writes is already public in
// the health response, so the dump discloses nothing new.
func (s *Server) dumpStatus() {
	s.Log.Status(fmt.Sprintf("Status: version %s, mode %s, pid %d",
		version.Version(), s.Mode.Mode, os.Getpid()))
}

// Shutdown takes every started subsystem down in reverse order. It
// reports every failure rather than stopping at the first, so one stuck
// subsystem cannot strand the rest.
func (s *Server) Shutdown() error {
	return s.shutdownWithRestore(nil)
}

func (s *Server) shutdownWithRestore(afterDatabaseClose func() error) error {
	var errs []error
	if s.updateWatchdog != nil {
		s.updateWatchdog.Stop()
		s.updateWatchdog = nil
	}
	s.shuttingDown = true
	if s.maintenanceCancel != nil {
		s.maintenanceCancel()
		s.maintenanceCancel = nil
	}
	s.maintenanceWG.Wait()

	// The listeners go first: no new request may arrive while the
	// databases that would serve it are closing.
	if err := s.stopScheduler(); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, s.stopOverlays()...)
	if err := s.stopHTTP(); err != nil {
		errs = append(errs, err)
	}
	if err := s.stopRateLimitCounters(); err != nil {
		errs = append(errs, fmt.Errorf("flush rate-limit counters: %w", err))
	}
	if s.healthCache != nil {
		errs = append(errs, s.healthCache.Close())
		s.healthCache = nil
	}
	if err := s.stopDNS(); err != nil {
		errs = append(errs, err)
	}
	if err := s.privilegedListeners.close(); err != nil {
		errs = append(errs, fmt.Errorf("close unclaimed privileged listeners: %w", err))
	}
	s.DNSQuery = nil
	s.SSL = nil
	s.Backup = nil
	if s.GeoIP != nil {
		if s.geoIPUpdateCancel != nil {
			s.geoIPUpdateCancel()
			s.geoIPUpdateCancel = nil
		}
		s.geoIPUpdateWG.Wait()
		errs = append(errs, s.GeoIP.Close())
		s.GeoIP = nil
	}
	if s.blocklistUpdateCancel != nil {
		s.blocklistUpdateCancel()
		s.blocklistUpdateCancel = nil
	}
	s.blocklistUpdateWG.Wait()
	s.Blocklists = nil
	if _, err := s.flushHealthRequestStats(context.Background()); err != nil {
		errs = append(errs, fmt.Errorf("flush health request statistics: %w", err))
	}

	if s.UsersDB != nil {
		errs = append(errs, s.UsersDB.Close())
		s.UsersDB = nil
	}
	if s.ServerDB != nil {
		errs = append(errs, s.ServerDB.Close())
		s.ServerDB = nil
	}
	if afterDatabaseClose != nil {
		errs = append(errs, afterDatabaseClose())
	}
	if s.pidPath != "" {
		errs = append(errs, pidfile.Remove(s.pidPath))
		s.pidPath = ""
	}
	if s.Log != nil {
		s.Log.Infof("Shutdown complete")
		errs = append(errs, s.Log.Close())
		s.Log = nil
	}

	return errors.Join(errs...)
}

// unwind tears down a partially started server and returns the original
// failure, with any teardown failure joined onto it.
func (s *Server) unwind(cause error) error {
	if err := s.Shutdown(); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// resolveModeSource picks the string mode.Resolve should see. The flag
// wins outright; an unset flag with MODE set leaves the environment to
// mode.Resolve; only when both are absent does the persisted server.mode
// apply, which keeps PART 6's ordering intact while giving PART 24's
// `--maintenance mode` somewhere to take effect.
func resolveModeSource(modeFlag string, p paths.Paths) string {
	if modeFlag != "" {
		return modeFlag
	}
	if os.Getenv("MODE") != "" {
		return ""
	}
	return config.PersistedMode(p)
}

// overridesFrom maps the directory flags onto the path overrides.
func overridesFrom(opts *cli.Options) paths.Overrides {
	return paths.Overrides{
		Config:  opts.Config,
		Data:    opts.Data,
		Cache:   opts.Cache,
		Logs:    opts.Log,
		Backup:  opts.Backup,
		PIDFile: opts.PIDFile,
	}
}

// applyCLIOverrides puts the command line on top of the configuration,
// which is the highest priority in the PART 12 precedence chain.
func applyCLIOverrides(cfg *config.Config, opts *cli.Options) {
	if opts.I2PSet {
		cfg.Server.I2P.Enabled = opts.I2P
	}
	if opts.Address != "" {
		cfg.Server.Listen = opts.Address
	}
	if ports, err := opts.Ports(); err == nil && len(ports) > 0 {
		cfg.Server.Port = ports[0]
		// A second --port value names the TLS listener, which PART 15
		// keeps separate from the plaintext one.
		if len(ports) > 1 {
			cfg.Server.SSL.Port = ports[1]
		}
	}
	if opts.BaseURL != "" {
		cfg.Server.BaseURL = opts.BaseURL
	}
}

// fileExists reports whether path names an existing file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
