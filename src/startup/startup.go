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
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	osuser "os/user"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/flock"
	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/cache"
	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/common/banner"
	"github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/cve"
	"github.com/webappsgo/redxt/src/daemon"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	dnstapservice "github.com/webappsgo/redxt/src/dnstap"
	"github.com/webappsgo/redxt/src/geoip"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/metrics"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/overlay"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/pidfile"
	"github.com/webappsgo/redxt/src/rotation"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server"
	serverbanner "github.com/webappsgo/redxt/src/server/banner"
	"github.com/webappsgo/redxt/src/server/middleware"
	signals "github.com/webappsgo/redxt/src/signal"
	"github.com/webappsgo/redxt/src/ssl"
	svcmgr "github.com/webappsgo/redxt/src/svcmgr"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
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
	// ExitIOError reports a failed read or write of requested command output.
	ExitIOError = 74
	// ExitRestart asks a supervising service manager to restart the server.
	ExitRestart = 75
)

var ErrDaemonized = errors.New("startup: daemon started")
var ErrEscalated = errors.New("startup: continued in elevated process")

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
	Out     io.Writer
	Err     io.Writer
	Program string
}

func (streams IO) diagnostic(format string, args ...any) {
	program := streams.Program
	if program == "" {
		program = paths.ProjectName()
	}
	_, _ = fmt.Fprintf(streams.Err, "%s: %s\n", program, fmt.Sprintf(format, args...))
}

// Server is a started server: every subsystem the sequence brought up,
// held so that Shutdown can take them back down in reverse order.
type Server struct {
	// Paths are the locations resolved once in step 7.
	Paths paths.Paths
	// appReset records whether startup completed the configured cutoff reset.
	appReset bool
	// Config is the loaded configuration.
	Config *config.Config
	// Mode is the resolved application mode.
	Mode mode.State
	// Log is the configured logger.
	Log          *logging.Logger
	streams      IO
	cliOptions   *cli.Options
	consoleColor bool
	// ServerDB holds the operational tables.
	ServerDB        *database.DB
	allowlistLookup *middleware.AllowlistLookup
	ipBlockLookup   *middleware.IPBlockLookup
	transferLimiter *middleware.TransferLimiter
	// UsersDB holds the identity tables.
	UsersDB *database.DB
	// EncryptionKeys reads current and grace-period encryption keys.
	EncryptionKeys *security.KeyRing
	// FirstRun reports whether this run created the configuration.
	FirstRun bool
	// SetupToken is the one-time first-run token. It is empty on every
	// subsequent run and is never persisted in plaintext.
	SetupToken string
	// Started is the instant the sequence began, which the health
	// document (PART 13) reports as the process uptime.
	Started                  time.Time
	agentHealth              *agentHealthRegistry
	clusterInstanceID        string
	serviceIdentity          svcmgr.Identity
	systemPrivilegeMode      bool
	privilegedListeners      privilegedListeners
	earlySettings            config.StartupSettings
	updateCandidate          bool
	agentSigningKeyGenerated bool
	updateAttemptedVersion   string
	updatePreviousVersion    string
	stagedUpdateWarning      bool
	dnsCredentialImport      *config.DNSCredentialFile
	dnsCredentialImportError string
	dnsCredentialImportPath  string
	updateWatchdog           *time.Timer
	instanceLock             *flock.Flock
	// HTTP is the listener set from PART 14, held so shutdown can drain
	// it before the databases behind it close.
	HTTP *server.Server
	// DNS is the Do53 UDP/TCP service backed by verified authoritative zones.
	DNS *dnsservice.Service
	// DNSRootHints contains the bootstrap root servers used by recursive DNS.
	DNSRootHints *dnsservice.RootHintsManager
	// DNSResolver is the iterative engine and its configured-forwarder health state.
	DNSResolver *dnsservice.IterativeResolver
	// DoT serves the same authoritative zone data through the shared TLS manager.
	DoT *dnsservice.DoTService
	// DoQ serves the same authoritative zone data over QUIC using the shared TLS manager.
	DoQ *dnsservice.DoQService
	// TFTP serves the published read-only boot assets.
	TFTP              *tftpservice.Service
	tftpHealthReady   atomic.Bool
	DHCPv4            *dhcpv4.Service
	DHCPv6            *dhcpv6.Service
	dhcpv4HealthReady atomic.Bool
	dhcpv6HealthReady atomic.Bool
	// DNSQuery is the shared authoritative engine for Do53 and encrypted DNS transports.
	DNSQuery       *dnsservice.Authoritative
	dnstapMu       sync.Mutex
	dnstapExporter *dnstapservice.Exporter
	dnstapWarnAt   atomic.Int64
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
	// GeoIP is the always-on PART 20 lookup service.
	GeoIP             *geoip.Service
	geoIPUpdateCancel context.CancelFunc
	geoIPUpdateWG     sync.WaitGroup
	CVE               *cve.Updater
	Trivy             *cve.TrivyUpdater
	cveUpdateCancel   context.CancelFunc
	cveUpdateWG       sync.WaitGroup
	// Blocklists is the immutable last-good request-filter snapshot manager.
	Blocklists            *blocklist.Manager
	blocklistSources      []blocklist.Source
	blocklistMu           sync.RWMutex
	blocklistUpdateCancel context.CancelFunc
	blocklistUpdateWG     sync.WaitGroup
	publicIPRefreshCancel context.CancelFunc
	publicIPRefreshWG     sync.WaitGroup
	learnedOriginUpdates  chan learnedOriginObservation
	learnedOriginCancel   context.CancelFunc
	learnedOriginWG       sync.WaitGroup
	// Backup is the PART 22 backup service. It is always non-nil once the
	// databases are open, because the scheduler's daily and hourly tasks
	// and the admin panel both drive it.
	Backup        *backup.Service
	adminNotifier interface {
		NotifyBackupResult(context.Context, bool, string)
		NotifyServerLifecycle(context.Context, bool)
		NotifySchedulerFailure(context.Context, string)
		NotifyDatabaseFailure(context.Context, time.Time, string)
		NotifyDiskLow(context.Context, string, int, uint64, int)
	}
	healthNotificationMu   sync.Mutex
	databaseFailureCount   int
	databaseFailureSince   time.Time
	databaseLastAlert      time.Time
	diskAlerts             map[string]time.Time
	lifecycleStarted       bool
	healthCache            cache.Cache
	healthCacheUnavailable atomic.Bool
	firstRunOperatorToken  string
	// Tor is the PART 32.1 hidden service, required and auto-enabled
	// whenever a Tor binary is found. It is nil only when no Tor binary
	// exists on the host.
	Tor *overlay.TorManager
	// I2P is the PART 32.2 eepsite. It is nil unless the resolved
	// i2p.enabled setting is true.
	I2P *overlay.I2PManager
	// overlayMu protects the manager pointers and lifecycle states because
	// overlay bootstrap runs after HTTP begins serving health requests.
	overlayMu        sync.RWMutex
	torState         string
	i2pState         string
	overlayContext   context.Context
	torListenerBound bool
	i2pListener      net.Listener
	overlayCancel    context.CancelFunc
	overlayWG        sync.WaitGroup
	securityMu       sync.Mutex
	// scheduler is the PART 19 internal task runner, held so Shutdown
	// can drain it before the databases it writes to close.
	scheduler                 *scheduler.Scheduler
	configSyncCancel          context.CancelFunc
	configSyncWG              sync.WaitGroup
	configWatchCancel         context.CancelFunc
	configWatchWG             sync.WaitGroup
	configReloadMu            sync.Mutex
	clusterFileMu             sync.Mutex
	clusterFileVersion        int64
	clusterFileSynced         bool
	clusterNodeID             string
	clusterSecretsMu          sync.Mutex
	webhookFailureMu          sync.Mutex
	webhookFailureLast        map[string]time.Time
	clusterSecretVersion      int64
	clusterSecretKeys         []string
	clusterSecretStateMu      sync.Mutex
	clusterSecretRevisions    map[string]int64
	clusterPGPVersion         int64
	clusterAssetMu            sync.Mutex
	clusterAssetBaseline      map[string]string
	clusterBootAssetSyncMu    sync.Mutex
	clusterBootAssetsSeen     map[int64]clusterBootAssetState
	clusterBootAssetsReady    atomic.Bool
	clusterBootAssetsRequired bool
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
	clusterJoinCancel      context.CancelFunc
	clusterJoinWG          sync.WaitGroup
	clusterJoinMaintenance atomic.Bool
	clusterJoinSince       time.Time
	clusterJoinAttempt     time.Time
	clusterJoinNextAttempt *time.Time
	clusterJoinAttempts    int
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
		if errors.Is(err, ErrDaemonized) || errors.Is(err, ErrEscalated) {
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
	server.lifecycleStarted = true
	if server.adminNotifier != nil {
		server.adminNotifier.NotifyServerLifecycle(context.Background(), true)
	}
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
	var tftpErrors <-chan error
	if server.TFTP != nil {
		tftpErrors = server.TFTP.Errors
	}
	var dhcpv4Errors <-chan error
	if server.DHCPv4 != nil {
		dhcpv4Errors = server.DHCPv4.Errors
	}
	var dhcpv6Errors <-chan error
	if server.DHCPv6 != nil {
		dhcpv6Errors = server.DHCPv6.Errors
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
	case err := <-tftpErrors:
		server.Log.Errorf("TFTP listener stopped: %v", err)
		if shutdownErr := server.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, shutdownErr)
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: TFTP listener stopped: %v\n", name, err)
		return ExitFailure
	case err := <-dhcpv4Errors:
		server.Log.Errorf("DHCPv4 listener stopped: %v", err)
		if shutdownErr := server.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, shutdownErr)
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: DHCPv4 listener stopped: %v\n", name, err)
		return ExitFailure
	case err := <-dhcpv6Errors:
		server.Log.Errorf("DHCPv6 listener stopped: %v", err)
		if shutdownErr := server.Shutdown(); shutdownErr != nil {
			err = errors.Join(err, shutdownErr)
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: DHCPv6 listener stopped: %v\n", name, err)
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
	streams.Program = name
	switch {
	case opts.Help:
		_, _ = fmt.Fprint(streams.Out, cli.Help(name, opts.Lang))
		return ExitOK, true
	case opts.Version:
		_, _ = fmt.Fprintln(streams.Out, version.String(name))
		return ExitOK, true
	case opts.Shell != "":
		return cli.RunShell(opts.Shell, opts.ShellName, name, streams.Out, streams.Err, opts.Lang), true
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
		streams.diagnostic("status: %v", err)
		return ExitFailure
	}

	target := cli.StatusOptions{
		Address:  cfg.Server.Listen,
		Port:     cfg.Server.Port,
		BaseURL:  cfg.Server.BaseURL,
		Program:  streams.Program,
		Language: i18n.ResolveOutputLanguage(opts.Lang, cfg.Server.I18n.DefaultLanguage),
	}
	forceColor, err := color.ParseColorFlag(opts.Color)
	if err != nil {
		streams.diagnostic("status: %v", err)
		return ExitUsage
	}
	configuredColor, _ := color.ParseOutputColor(cfg.Server.Output.Color)
	target.ForceColor = forceColor
	target.ConfiguredColor = configuredColor
	target.ConfiguredEmoji = cfg.Server.Output.Emoji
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
	instanceID, err := newProcessClusterInstanceID()
	if err != nil {
		return nil, err
	}
	s := &Server{
		Started:           time.Now(),
		transferLimiter:   middleware.NewTransferLimiter(),
		clusterInstanceID: instanceID,
		streams:           streams,
		cliOptions:        opts,
		restoreRequested:  make(chan func() error, 1),
		restartRequested:  make(chan struct{}, 1),
	}

	// Step 7: resolve every path once, CLI flag over environment
	// variable over OS default.
	s.Paths = paths.ResolveWith(overridesFrom(opts))
	if err := os.MkdirAll(s.Paths.Config, 0o750); err != nil {
		return nil, fmt.Errorf("startup: create config directory for instance lock: %w", err)
	}
	s.instanceLock = flock.New(filepath.Join(s.Paths.Config, "instance.lock"))
	locked, err := s.instanceLock.TryRLock()
	if err != nil {
		return nil, fmt.Errorf("startup: acquire shared instance lock: %w", err)
	}
	if !locked {
		return nil, fmt.Errorf("startup: already running: cannot acquire shared instance lock")
	}
	lockTransferred := false
	defer func() {
		if !lockTransferred && s.instanceLock != nil {
			_ = s.instanceLock.Unlock()
		}
	}()
	running, runningPID, err := pidfile.CheckAs(s.Paths.PIDFile, pidfile.BinaryName)
	if err != nil {
		return nil, fmt.Errorf("startup: check server PID file: %w", err)
	}
	if running && runningPID != os.Getpid() {
		return nil, fmt.Errorf("startup: already running (pid %d)", runningPID)
	}
	reset, err := runAppResetWithPolicy(ctx, s.Paths, config.AppReset, config.AppResetCutoff, s.instanceLock)
	if err != nil {
		return nil, err
	}
	s.appReset = reset
	s.systemPrivilegeMode = startupPrivilegeLifecycleEnabled && paths.StartedElevated() && runtime.GOOS != "windows"

	cliPorts, err := opts.Ports()
	if err != nil {
		return nil, err
	}
	// The path resolver has already enforced private configuration modes before
	// reading directory settings; this peek supplies the channel for step 7b.
	s.earlySettings = config.PeekStartupSettings(s.Paths, cliPorts, opts.Address)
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
		applied, applyErr := update.NewClient().ApplyStagedUpdate(applyCtx, s.Paths.Data, currentBinary, version.Version(), s.earlySettings.UpdateBranch, int(s.serviceIdentity.UID))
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
	var auditGroupID int
	var auditGroupEnabled bool
	auditFilename := filepath.Join(s.Paths.Logs, config.DefaultConfig().Logs.Audit.Filename)
	if s.systemPrivilegeMode {
		auditPermissions := config.PeekAuditPermissions(s.Paths)
		auditFilename = filepath.Join(s.Paths.Logs, auditPermissions.Filename)
		if auditPermissions.Group != "" {
			group, groupErr := osuser.LookupGroup(auditPermissions.Group)
			if groupErr != nil {
				privilegeWarnings = append(privilegeWarnings, fmt.Sprintf("unknown audit log group %q; using private audit permissions", auditPermissions.Group))
			} else if _, scanErr := fmt.Sscan(group.Gid, &auditGroupID); scanErr != nil {
				privilegeWarnings = append(privilegeWarnings, fmt.Sprintf("invalid audit log group %q; using private audit permissions", auditPermissions.Group))
			} else {
				auditGroupEnabled = true
			}
		}
	}
	permissionOptions := paths.PermissionRepairOptions{
		AuditGroupEnabled: auditGroupEnabled,
		AuditFilename:     auditFilename,
		OnRepair: func(path string, oldMode, newMode os.FileMode) {
			permissionRepairs = append(permissionRepairs, fmt.Sprintf("repaired permissions for %s: %04o -> %04o", path, oldMode.Perm(), newMode.Perm()))
		},
		OnACLRepair: func(path string) {
			permissionRepairs = append(permissionRepairs, fmt.Sprintf("repaired private ACL for %s: inherited ACL -> service, System, and Administrators only", path))
		},
		OnWarning: func(path string, fileMode os.FileMode, err error) {
			privilegeWarnings = append(privilegeWarnings, fmt.Sprintf("could not repair permissions for %s (mode %04o): %v", path, fileMode.Perm(), err))
		},
	}
	if err := paths.RepairAllPermissions(s.Paths, permissionOptions); err != nil {
		return nil, err
	}
	if s.systemPrivilegeMode {
		warn := func(format string, values ...any) {
			privilegeWarnings = append(privilegeWarnings, fmt.Sprintf(format, values...))
		}
		if err := chownStartupPaths(s.Paths, s.serviceIdentity, warn); err != nil {
			return nil, err
		}
		if auditFilename != "" {
			if err := prepareAuditLogPermissions(s.Paths.Logs, auditFilename, s.serviceIdentity, auditGroupID, auditGroupEnabled); err != nil {
				return nil, err
			}
		}
	} else if runtime.GOOS != "windows" {
		identity := svcmgr.Identity{UID: os.Getuid(), GID: os.Getgid()}
		if err := prepareAuditLogPermissions(s.Paths.Logs, auditFilename, identity, 0, false); err != nil {
			return nil, err
		}
	}

	// Read the persisted mode only after the path permission repair so
	// server.yml is never consulted before its private mode is enforced.
	s.Mode = mode.Resolve(resolveModeSource(opts.Mode, s.Paths), opts.DebugFlag())

	if opts.Mode != "" {
		s.earlySettings.Mode = string(s.Mode.Mode)
		s.earlySettings.ModeSource = "command-line flag --mode"
	} else if os.Getenv("MODE") != "" {
		s.earlySettings.Mode = string(s.Mode.Mode)
		s.earlySettings.ModeSource = "environment variable MODE"
	}
	if !s.systemPrivilegeMode && !pidfile.IsContainer() && s.earlySettings.PIDFile {
		if err := paths.EnsurePIDFile(s.Paths.PIDFile, paths.DirMode()); err != nil {
			return nil, err
		}
	}
	willDaemonize := runtime.GOOS != "windows" && !pending.RolledBack && serviceManagerDetector() == "manual" && (opts.Daemon || s.earlySettings.Daemonize)
	if s.earlySettings.DNSUpdateTSIGFile != "" && (!willDaemonize || daemonChildDetector()) {
		configuredPath := s.earlySettings.DNSUpdateTSIGFile
		if !filepath.IsAbs(configuredPath) {
			configuredPath = filepath.Join(s.Paths.Config, "ssl", configuredPath)
		}
		s.dnsCredentialImportPath = configuredPath
		credentials, importErr := config.ReadDNSCredentialFile(s.Paths.Config, s.earlySettings.DNSUpdateTSIGFile)
		if importErr != nil {
			s.dnsCredentialImportError = importErr.Error()
		} else {
			s.dnsCredentialImport = &credentials
		}
	}
	if runtime.GOOS == "windows" {
		if opts.Daemon {
			_, _ = fmt.Fprintln(streams.Err, "--daemon is ignored on Windows; continuing in the foreground")
		}
	} else if willDaemonize && !daemonChildDetector() {
		pid, err := daemonizeProcess()
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(streams.Out, "Daemon started with PID %d\n", pid)
		return nil, ErrDaemonized
	}
	if runtime.GOOS != "windows" && s.earlySettings.Listen == "::" && !supportsIPv6Listener() {
		s.earlySettings.Listen = "0.0.0.0"
		privilegeWarnings = append(privilegeWarnings, "IPv6 listener is unavailable; using IPv4 address 0.0.0.0")
	}

	if runtime.GOOS != "windows" {
		listeners, bindErr := bindPrivilegedListeners(s.earlySettings.ListenerConfig())
		if bindErr != nil {
			var portErr *privilegedPortBindError
			if !s.systemPrivilegeMode && errors.As(bindErr, &portErr) && isPermissionBindError(portErr.Err) {
				if tryPrivilegeEscalation("cli.port_escalation_required", os.Args[1:], streams) {
					return nil, ErrEscalated
				}
				return nil, portPrivilegeError(portErr, cli.BinaryName())
			}
			return nil, bindErr
		}
		s.privilegedListeners = listeners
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
	logger, err := logging.New(defaults.Logs, s.Paths.Logs, logging.Options{
		Debug:           s.Mode.Debug,
		Mode:            string(s.Mode.Mode),
		ConfigDir:       s.Paths.Config,
		Loki:            defaults.Metrics.Loki,
		SensitiveValues: defaults.RedactionValues(),
		Console:         streams.Out,
		ConsoleColor:    useColor,
		Version:         version.Version(),
		AuditFileMode:   auditLogMode(s.systemPrivilegeMode, auditGroupEnabled),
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
		notice := update.RollbackNotice{
			PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion,
			FailureStage: "readiness", Reason: "candidate_did_not_reach_readiness",
		}
		var noticeErr error
		if s.systemPrivilegeMode {
			noticeErr = update.WriteRollbackNoticeForOwner(s.Paths.Data, notice, s.serviceIdentity.UID, s.serviceIdentity.GID)
		} else {
			noticeErr = update.WriteRollbackNotice(s.Paths.Data, notice)
		}
		if noticeErr != nil {
			s.Log.Audit(logging.AuditEntry{
				Event: "update.rollback_failed", Category: logging.CategoryServer,
				Severity: logging.SeverityError,
				Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
				Details: map[string]any{
					"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion,
					"failure_stage": "notification", "reason": "rollback_notice_write_failed",
				},
				Result: logging.ResultFailure,
			})
		}
		s.Log.Audit(logging.AuditEntry{
			Event: "update.rollback_started", Category: logging.CategoryServer,
			Severity: logging.SeverityWarn,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
			Details:  map[string]any{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness", "reason": "candidate_did_not_reach_readiness"},
			Result:   logging.ResultSuccess,
		})
		s.Log.Audit(logging.AuditEntry{
			Event: "update.rolled_back", Category: logging.CategoryServer,
			Severity: logging.SeverityWarn,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
			Details:  map[string]any{"previous_version": pending.PreviousVersion, "attempted_version": pending.AttemptedVersion, "failure_stage": "readiness", "reason": "candidate_did_not_reach_readiness"},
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
	// Step 13: load the configuration. An invalid value is replaced
	// with its default and warned about; it never fails startup.
	cfg, err := config.LoadWithStartupSettings(s.Paths, s.earlySettings)
	if err != nil {
		return nil, s.unwind(err)
	}
	if s.appReset || cfg.Source("server.spec_version") == "" {
		cfg.Server.SpecVersion = config.InstallSpecVersion()
		if err := cfg.Save(); err != nil {
			return nil, s.unwind(fmt.Errorf("record specification version: %w", err))
		}
	}
	if s.dnsCredentialImportError != "" {
		s.Log.Errorf("DNSUPDATE_TSIG_FILE %s: key file import failed: %s", s.dnsCredentialImportPath, s.dnsCredentialImportError)
	} else if s.dnsCredentialImport != nil {
		if s.dnsCredentialImport.WarnMode {
			s.Log.Warnf("DNSUPDATE_TSIG_FILE %s: key file is readable by group or others", s.dnsCredentialImportPath)
		}
		if changed := applyImportedDNSCredentials(cfg, *s.dnsCredentialImport, s.dnsCredentialImportPath); len(changed) > 0 {
			if err := cfg.Save(); err != nil {
				return nil, s.unwind(fmt.Errorf("persist imported DNS credentials: %w", err))
			}
			s.Log.Audit(logging.AuditEntry{
				Event: "config.updated", Category: logging.CategoryConfiguration,
				Severity: logging.SeverityInfo,
				Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
				Details:  map[string]any{"variables": changed}, Result: logging.ResultSuccess,
			})
		}
	}
	if s.systemPrivilegeMode && cfg.Logs.Audit.Group != "" && !auditGroupEnabled {
		cfg.Logs.Audit.Group = ""
	}
	if !s.systemPrivilegeMode && cfg.Logs.Audit.Group != "" {
		s.Log.Warnf("logging.audit_log.group is ignored outside system service mode")
		cfg.Logs.Audit.Group = ""
	}
	if !s.systemPrivilegeMode && runtime.GOOS != "windows" {
		identity := svcmgr.Identity{UID: os.Getuid(), GID: os.Getgid()}
		filename := filepath.Join(s.Paths.Logs, cfg.Logs.Audit.Filename)
		if err := prepareAuditLogPermissions(s.Paths.Logs, filename, identity, 0, false); err != nil {
			return nil, s.unwind(err)
		}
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
			generatedSecrets = append(generatedSecrets, "security.encryption_key")
			s.Log.Infof("Generated the server encryption key")
		}
		tokenCreated, err := config.EnsureOperatorToken(cfg, func() (string, error) {
			return security.GenerateToken(security.PrefixAdmin)
		})
		if err != nil {
			return nil, s.unwind(err)
		}
		if tokenCreated {
			generatedSecrets = append(generatedSecrets, "server.operator_token")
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
		if err := prepareAuditLogPermissions(s.Paths.Logs, auditFilename, s.serviceIdentity, auditGroupID, auditGroupEnabled); err != nil {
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
	} else {
		s.clusterBootAssetsRequired = s.ServerDB.Driver() == database.DriverPostgres
		if err := s.syncClusterBootAssets(ctx); err != nil {
			s.Log.Warnf("Cluster PXE assets are not ready on this node")
		} else {
			s.clusterBootAssetsReady.Store(true)
		}
		if err := s.reconfigureLoggerFromCurrentConfig(); err != nil {
			return nil, s.unwind(err)
		}
		if err := s.startDNS(); err != nil {
			return nil, s.unwind(err)
		}
	}
	if s.UsersDB != nil && s.ServerDB != nil {
		if err := s.startDHCP(ctx); err != nil {
			return nil, s.unwind(err)
		}
	} else {
		s.closeDHCPPrebound()
	}
	if err := s.startTFTP(ctx); err != nil {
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
	s.startCVE(ctx)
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
	s.Config.EnableRestartDeferral()
	if err := s.startHTTP(ctx); err != nil {
		return nil, s.unwind(err)
	}
	s.startAutomatedClusterJoin(ctx)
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

	if s.ServerDB != nil && s.UsersDB != nil {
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
	s.startConfigFileWatcher(ctx)

	lockTransferred = true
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
	replacement, err := logging.New(s.Config.Logs, s.Paths.Logs, logging.Options{
		Debug:           s.Mode.Debug,
		Mode:            string(s.Mode.Mode),
		ConfigDir:       s.Paths.Config,
		Loki:            s.Config.Metrics.Loki,
		SensitiveValues: s.Config.RedactionValues(),
		Console:         streams.Out,
		ConsoleColor:    useColor,
		Version:         version.Version(),
		AuditFileMode:   auditLogMode(s.systemPrivilegeMode, s.Config.Logs.Audit.Group != ""),
	})
	if err != nil {
		return err
	}

	previous := s.Log
	s.Log = replacement
	s.consoleColor = useColor
	return previous.Close()
}

func auditLogMode(systemMode, groupEnabled bool) os.FileMode {
	if systemMode && groupEnabled {
		return 0o640
	}
	return 0o600
}

func (s *Server) reconfigureLoggerFromCurrentConfig() error {
	configuredColor, err := color.ParseOutputColor(s.Config.Server.Output.Color)
	if err != nil {
		return err
	}
	useColor := color.ColorEnabledWithConfig(s.forceColor, configuredColor)
	return s.reconfigureLogging(s.streams, useColor)
}

// openDatabases performs step 15.
func (s *Server) openDatabases(ctx context.Context) error {
	dbConfigs := appResetDatabaseConfigs(s.Config)
	if len(dbConfigs) == 0 {
		dbConfigs = []config.Database{s.Config.Server.Database}
	}
	dbConfigs, err := orderResetDatabasesByPromotion(ctx, s.Config, s.Paths.DB, dbConfigs)
	if err != nil {
		return fmt.Errorf("select promoted database primary: %w", err)
	}
	if config.AppReset {
		_, _, err := resetConfiguredDatabases(ctx, dbConfigs, s.Paths.DB, true, config.AppResetCutoff, func() {
			clearApplicationCache(ctx, s.Config, s.Paths.Config)
		})
		if err != nil {
			return fmt.Errorf("reset newly connected database before schema initialization: %w", err)
		}
	}
	serverDB, err := database.OpenServer(dbConfigs[0], s.Paths.DB)
	if err != nil {
		return err
	}
	s.ServerDB = serverDB
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		return err
	}
	if err := database.RunMigrations(ctx, serverDB, s.Config.Server.SpecVersion); err != nil {
		return err
	}
	if s.appReset || s.FirstRun {
		if err := recordSpecVersion(ctx, serverDB); err != nil {
			return err
		}
	}
	allowlistEntries, err := loadAllowlistEntries(ctx, serverDB, s.Config.Server.Security.Allowlist)
	if err != nil {
		return fmt.Errorf("load allowlist entries: %w", err)
	}
	s.allowlistLookup, err = middleware.NewAllowlistLookup(allowlistEntries)
	if err != nil {
		return fmt.Errorf("compile allowlist entries: %w", err)
	}
	ipBlockEntries, err := loadIPBlockEntries(ctx, serverDB)
	if err != nil {
		return fmt.Errorf("load persistent IP blocks: %w", err)
	}
	s.ipBlockLookup, err = middleware.NewIPBlockLookup(ipBlockEntries)
	if err != nil {
		return fmt.Errorf("compile persistent IP blocks: %w", err)
	}

	usersDB, err := database.OpenUsers(dbConfigs[0], s.Paths.DB)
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
	if !s.Config.SecretsUnavailable() {
		rotationService := rotation.Service{Config: s.Config, ServerDB: serverDB, UsersDB: usersDB}
		keyRing, _, err := rotationService.RecoverEncryptionKeyRotation(ctx)
		if err != nil {
			return fmt.Errorf("recover encryption key rotation: %w", err)
		}
		s.EncryptionKeys = keyRing
	}
	if serverDB.Driver() == database.DriverPostgres {
		if err := s.syncInitialClusterConfig(ctx); err != nil {
			return err
		}
		if err := s.initializeClusterPGP(ctx); err != nil {
			return fmt.Errorf("initialize cluster PGP keys: %w", err)
		}
	}
	if !s.Config.SecretsUnavailable() {
		rotationService := rotation.Service{Config: s.Config, ServerDB: serverDB, UsersDB: usersDB}
		if _, err := rotationService.RecoverInstallationSecretRotation(ctx); err != nil {
			return fmt.Errorf("recover installation secret rotation: %w", err)
		}
	}
	if !s.Config.SecretsUnavailable() {
		created, err := ensureAgentSigningKey(ctx, serverDB, s.Config, security.GenerateAgentSigningKey)
		if err != nil {
			return fmt.Errorf("initialize agent instruction signing key: %w", err)
		}
		if created {
			s.agentSigningKeyGenerated = true
			if err := s.Config.Save(); err != nil {
				return fmt.Errorf("persist agent instruction signing key: %w", err)
			}
			s.agentSigningKeyGenerated = false
			if s.Log != nil {
				s.Log.Audit(logging.AuditEntry{
					Event: "config.secret_generated", Category: logging.CategoryConfiguration,
					Severity: logging.SeverityInfo, Actor: logging.AuditActor{Type: logging.ActorSystem, ID: "startup"},
					Details: map[string]any{"name": "agent.signing_key"}, Result: logging.ResultSuccess,
				})
			}
		}
	}
	if serverDB.Driver() == database.DriverPostgres {
		s.startClusterConfigSync(ctx)
	}
	if err := s.recoverSecurityPGP(ctx); err != nil {
		return fmt.Errorf("recover security key rotation: %w", err)
	}

	s.Log.Infof("Database ready (driver %s)", serverDB.Driver())
	return nil
}

func (s *Server) syncInitialClusterConfig(ctx context.Context) error {
	nodeID, err := s.nodeIdentityID(ctx)
	if err != nil {
		return fmt.Errorf("identify cluster config writer: %w", err)
	}
	shared, err := s.Config.SharedValues()
	if err != nil {
		return fmt.Errorf("collect shared configuration: %w", err)
	}
	initialized, err := database.InitializeClusterConfig(ctx, s.ServerDB, shared, "node:"+nodeID)
	if err != nil {
		return fmt.Errorf("initialize cluster configuration: %w", err)
	}
	if _, err := database.EnsureClusterIdentity(ctx, s.ServerDB, s.Config.Server.ApplicationName); err != nil {
		return fmt.Errorf("initialize cluster identity: %w", err)
	}
	if key := s.Config.ClusterAPIKey(); key != "" && s.Config.ClusterAPIServer() == "" {
		if _, err := database.InitializeClusterAPIKey(ctx, s.ServerDB, key); err != nil {
			return fmt.Errorf("initialize cluster API key: %w", err)
		}
	}
	clusterAPIKeyEnabled, err := database.HasClusterAPIKey(ctx, s.ServerDB)
	if err != nil {
		return fmt.Errorf("check cluster API key state: %w", err)
	}
	if clusterAPIKeyEnabled && s.Log != nil {
		s.Log.Warnf("CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
	}
	s.clusterNodeID = nodeID
	if err := s.initializeClusterSharedSecrets(ctx, nodeID); err != nil {
		return err
	}
	s.Config.SetClusterSecretWriter(s.publishClusterSecretValues)
	snapshot, err := database.ReadClusterConfig(ctx, s.ServerDB)
	if err != nil {
		return fmt.Errorf("read cluster configuration: %w", err)
	}
	if initialized {
		if err := s.seedClusterAssets(ctx, snapshot, nodeID); err != nil {
			return err
		}
		snapshot, err = database.ReadClusterConfig(ctx, s.ServerDB)
		if err != nil {
			return fmt.Errorf("read cluster assets after initialization: %w", err)
		}
	}
	if err := s.applyClusterConfigSnapshot(snapshot); err != nil {
		return fmt.Errorf("load cluster configuration: %w", err)
	}
	return nil
}

// ensureSetupToken creates a file-backed first-run token only when setup is pending.
func (s *Server) ensureSetupToken(ctx context.Context) (string, error) {
	complete, err := setupIsComplete(ctx, s.UsersDB)
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.Paths.Config, security.SetupTokenFilename)
	if complete {
		return "", security.RemoveSetupTokenHash(path)
	}
	return security.EnsureSetupTokenHash(path)
}

func setupIsComplete(ctx context.Context, usersDB *database.DB) (bool, error) {
	var primary bool
	err := database.QueryRowContext(ctx, usersDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&primary) },
		`SELECT EXISTS(SELECT 1 FROM admins WHERE source <> 'setup_pending')`)
	return primary, err
}

// announce performs step 20.
func (s *Server) announce(streams IO) {
	urls := s.listenURLs()
	setupToken := ""
	if s.SetupToken != "" && interactiveOperatorTTY(streams) {
		setupToken = s.SetupToken
	}
	info := s.serverBannerInfo(streams.Out)
	info.AdminToken = s.firstRunOperatorToken
	banner.Print(serverbanner.Build(info))
	s.firstRunOperatorToken = ""
	if setupToken != "" {
		logging.ConsoleMu.Lock()
		_, _ = fmt.Fprintf(streams.Out, "Setup token: %s\n", setupToken)
		logging.ConsoleMu.Unlock()
	}
	s.SetupToken = ""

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
	if s.clusterJoinCancel != nil {
		s.clusterJoinCancel()
		s.clusterJoinCancel = nil
	}
	s.clusterJoinWG.Wait()
	if s.lifecycleStarted && s.adminNotifier != nil {
		s.adminNotifier.NotifyServerLifecycle(context.Background(), false)
		s.lifecycleStarted = false
	}
	if s.maintenanceCancel != nil {
		s.maintenanceCancel()
		s.maintenanceCancel = nil
	}
	s.maintenanceWG.Wait()
	if s.configSyncCancel != nil {
		s.configSyncCancel()
		s.configSyncCancel = nil
	}
	s.configSyncWG.Wait()
	if s.configWatchCancel != nil {
		s.configWatchCancel()
		s.configWatchCancel = nil
	}
	s.configWatchWG.Wait()
	if s.publicIPRefreshCancel != nil {
		s.publicIPRefreshCancel()
		s.publicIPRefreshCancel = nil
	}
	s.publicIPRefreshWG.Wait()

	// The listeners go first: no new request may arrive while the
	// databases that would serve it are closing.
	if err := s.stopScheduler(); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, s.stopOverlays()...)
	if err := s.stopHTTP(); err != nil {
		errs = append(errs, err)
	}
	if s.learnedOriginCancel != nil {
		s.learnedOriginCancel()
		s.learnedOriginCancel = nil
	}
	s.learnedOriginWG.Wait()
	if err := s.stopRateLimitCounters(); err != nil {
		errs = append(errs, fmt.Errorf("flush rate-limit counters: %w", err))
	}
	if s.healthCache != nil {
		errs = append(errs, s.healthCache.Close())
		s.healthCache = nil
	}
	if err := s.stopTFTP(); err != nil {
		errs = append(errs, err)
	}
	if err := s.stopDHCP(); err != nil {
		errs = append(errs, err)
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
	if s.cveUpdateCancel != nil {
		s.cveUpdateCancel()
		s.cveUpdateCancel = nil
	}
	s.cveUpdateWG.Wait()
	if s.CVE != nil {
		health.Unregister("cve_nvd")
		s.CVE = nil
	}
	if s.Trivy != nil {
		health.Unregister("trivy_db")
		s.Trivy = nil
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
	if s.instanceLock != nil {
		errs = append(errs, s.instanceLock.Unlock())
		s.instanceLock = nil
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
	if opts == nil {
		return
	}
	if opts.I2PSet {
		cfg.Server.I2P.Enabled = opts.I2P
		cfg.SetSource("i2p.enabled", "command-line flag --i2p")
	}
	if opts.Address != "" {
		cfg.Server.Listen = opts.Address
		cfg.SetSource("server.address", "command-line flag --address")
	}
	if ports, err := opts.Ports(); err == nil && len(ports) > 0 {
		cfg.Server.Port = ports[0]
		cfg.SetSource("server.port", "command-line flag --port")
		// A second --port value names the TLS listener, which PART 15
		// keeps separate from the plaintext one.
		if len(ports) > 1 {
			cfg.Server.SSL.Port = ports[1]
			cfg.SetSource("ssl.port", "command-line flag --port")
		}
	}
	if opts.BaseURL != "" {
		cfg.Server.BaseURL = opts.BaseURL
		cfg.SetSource("server.base_path", "command-line flag --baseurl")
	}
}

// fileExists reports whether path names an existing file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
