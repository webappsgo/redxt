package database

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	mssqldb "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/tursodatabase/libsql-client-go/libsql"
	"github.com/webappsgo/redxt/src/config"
)

// Connection-pool defaults from PART 10 "Pool Sizing Guidelines" for a small
// deployment of one or two nodes. A configured value always wins; these apply
// only when server.yml leaves the setting at zero or negative.
const (
	// DefaultMaxOpenConns caps total open connections.
	DefaultMaxOpenConns = 25
	// DefaultMaxIdleConns caps idle connections held in the pool.
	DefaultMaxIdleConns = 5
	// DefaultConnMaxLifetime retires a connection after this age.
	DefaultConnMaxLifetime = 5 * time.Minute
	// DefaultConnMaxIdleTime retires an idle connection after this long.
	DefaultConnMaxIdleTime = time.Minute
)

// PingTimeout bounds the connectivity check performed after opening a pool,
// per the PART 10 NewDB implementation.
const PingTimeout = 5 * time.Second

// Directory and file permissions for a file-backed database. The database
// holds hashed credentials and encrypted key material, so it is never
// world-readable.
const (
	// DirMode is the mode of the database directory.
	DirMode os.FileMode = 0o750
	// FileMode is the mode of a created database file.
	FileMode os.FileMode = 0o640
)

// SQLiteBusyTimeout is the busy_timeout pragma value applied to every SQLite
// connection, in milliseconds. Writes serialize under WAL, so a writer that
// finds the database locked waits this long before returning SQLITE_BUSY.
const SQLiteBusyTimeout = 5000

// ErrDriverUnavailable reports a configured database type that this build
// cannot open.
var ErrDriverUnavailable = errors.New("database: driver not available in this build")

// OpenServer opens server.db inside dir: the server and instance state store.
func OpenServer(cfg config.Database, dir string) (*DB, error) {
	return Open(cfg, dir, ServerDBFile, "server")
}

// OpenReadOnlyServer opens the existing server store without creating its
// directory or file. SQLite is opened with mode=ro; remote drivers receive
// only the connection's normal read-only operations from the caller.
func OpenReadOnlyServer(cfg config.Database, dir string) (*DB, error) {
	driver := config.NormalizeDatabaseDriver(cfg.Type)
	if driver == "" {
		driver = DriverSQLite
	}
	if driver != DriverSQLite {
		return Open(cfg, dir, ServerDBFile, "server")
	}
	path := filepath.Join(dir, ServerDBFile)
	if cfg.URL != "" {
		var err error
		path, err = configuredSQLitePath(cfg.URL)
		if err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("database: inspect existing server database: %w", err)
	}
	openPath := path
	if info.Mode()&os.ModeSymlink != 0 {
		openPath, err = filepath.EvalSymlinks(path)
		if err != nil {
			return nil, fmt.Errorf("database: resolve existing server database: %w", err)
		}
		info, err = os.Stat(openPath)
		if err != nil {
			return nil, fmt.Errorf("database: inspect linked server database: %w", err)
		}
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("database: existing server database is not a regular file")
	}
	query := url.Values{}
	query.Set("mode", "ro")
	query.Add("_pragma", "foreign_keys(1)")
	query.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", SQLiteBusyTimeout))
	dsn := (&url.URL{Scheme: "file", Path: openPath, RawQuery: query.Encode()}).String()
	handle, err := sql.Open(DriverSQLite, dsn)
	if err != nil {
		return nil, fmt.Errorf("database: open existing server database: %w", err)
	}
	applyPool(handle, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), PingTimeout)
	defer cancel()
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("database: ping existing server database: %w", err)
	}
	return &DB{DB: handle, driver: DriverSQLite, name: "server", path: path}, nil
}

// OpenUsers opens users.db inside dir: the accounts, organizations, and
// org-owned DNS data store.
func OpenUsers(cfg config.Database, dir string) (*DB, error) {
	driver := config.NormalizeDatabaseDriver(cfg.Type)
	if (driver == "" || driver == DriverSQLite) && cfg.URL != "" {
		path, err := configuredSQLitePath(cfg.URL)
		if err != nil {
			return nil, err
		}
		cfg.URL = (&url.URL{Scheme: "file", Path: filepath.Join(filepath.Dir(path), UsersDBFile)}).String()
	}
	return Open(cfg, dir, UsersDBFile, "users")
}

// SQLiteFilePath returns the resolved path for one SQLite store without
// creating its parent directory or file.
func SQLiteFilePath(cfg config.Database, dir, file string) (string, error) {
	if config.NormalizeDatabaseDriver(cfg.Type) != "" && config.NormalizeDatabaseDriver(cfg.Type) != DriverSQLite {
		return "", errors.New("database: SQLite path requested for a remote driver")
	}
	if cfg.URL != "" {
		path, err := configuredSQLitePath(cfg.URL)
		if err != nil {
			return "", err
		}
		if file == UsersDBFile {
			return filepath.Join(filepath.Dir(path), UsersDBFile), nil
		}
		return path, nil
	}
	if dir == "" || file == "" {
		return "", errors.New("database: invalid SQLite store path")
	}
	return filepath.Join(dir, file), nil
}

// Open creates a pooled handle for one of the application's databases.
//
// dir is the SQLite directory, normally paths.Paths.DB; file is the SQLite
// file name; name is the logical store name recorded on the handle. The
// directory is created 0750 and a newly created database file is 0640.
//
// Pool limits come from cfg, falling back to the PART 10 defaults for any
// value left unset. A 5-second PingContext verifies the connection; a failed
// ping is an error and the pool is closed before returning.
//
// A configured type without a compiled driver returns ErrDriverUnavailable.
// The connection string in cfg.URL, cfg.Host, cfg.User, and cfg.Password is never
// echoed into an error, so a password in server.yml cannot leak through a
// startup failure message.
func Open(cfg config.Database, dir, file, name string) (*DB, error) {
	driver := config.NormalizeDatabaseDriver(cfg.Type)
	if driver == "" {
		driver = DriverSQLite
	}
	if driver == DriverLibSQL {
		return openLibSQL(cfg, name)
	}
	if driver == DriverPostgres {
		return openPostgres(cfg, name)
	}
	if driver == DriverMySQL {
		return openMySQL(cfg, name)
	}
	if driver == DriverMSSQL {
		return openMSSQL(cfg, name)
	}
	if driver != DriverSQLite {
		return nil, fmt.Errorf("database: type %q: %w", driver, ErrDriverUnavailable)
	}

	var path string
	var err error
	if cfg.URL != "" {
		path, err = configuredSQLitePath(cfg.URL)
		if err == nil {
			path, err = prepareFilePath(path)
		}
	} else {
		path, err = prepareFile(dir, file)
	}
	if err != nil {
		return nil, err
	}

	handle, err := sql.Open(DriverSQLite, sqliteDSN(path))
	if err != nil {
		return nil, fmt.Errorf("database: open %s: %w", name, err)
	}

	applyPool(handle, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), PingTimeout)
	defer cancel()
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("database: ping %s: %w", name, err)
	}

	return &DB{DB: handle, driver: DriverSQLite, name: name, path: path}, nil
}

func openMySQL(cfg config.Database, name string) (*DB, error) {
	settings := mysql.NewConfig()
	settings.ParseTime = true
	settings.User = cfg.User
	settings.Passwd = cfg.Password
	settings.DBName = cfg.Name
	settings.Net = "tcp"
	port := cfg.Port
	if port <= 0 {
		port = 3306
	}
	settings.Addr = net.JoinHostPort(cfg.Host, fmt.Sprint(port))
	if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil || (u.Scheme != "mysql" && u.Scheme != "mariadb") || u.Hostname() == "" {
			return nil, errors.New("database: invalid MySQL connection URL")
		}
		if u.User != nil {
			settings.User = u.User.Username()
			settings.Passwd, _ = u.User.Password()
		}
		settings.Addr = u.Host
		if u.Port() == "" {
			settings.Addr = net.JoinHostPort(u.Hostname(), "3306")
		}
		settings.DBName = strings.TrimPrefix(u.Path, "/")
		if u.Query().Get("tls") == "false" || strings.EqualFold(cfg.SSLMode, "disable") {
			settings.TLSConfig = "false"
		} else if cfg.SSLMode != "" && !strings.EqualFold(cfg.SSLMode, "prefer") {
			settings.TLSConfig = "true"
		}
	}
	if cfg.SSLMode != "" && !strings.EqualFold(cfg.SSLMode, "disable") {
		tlsConfig, err := databaseTLSConfig(cfg)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256([]byte(cfg.SSLMode + "|" + cfg.SSLCA + "|" + cfg.SSLCert + "|" + cfg.SSLKey + "|" + cfg.Host))
		name := "redxt-" + hex.EncodeToString(digest[:8])
		if err := mysql.RegisterTLSConfig(name, tlsConfig); err != nil {
			return nil, errors.New("database: cannot register MySQL TLS settings")
		}
		settings.TLSConfig = name
	}
	handle, err := sql.Open(DriverMySQL, settings.FormatDSN())
	if err != nil {
		return nil, errors.New("database: cannot configure MySQL connection")
	}
	return pingRemote(handle, DriverMySQL, name, cfg)
}

func databaseTLSConfig(cfg config.Database) (*tls.Config, error) {
	result := &tls.Config{MinVersion: tls.VersionTLS12}
	if err := applyDatabaseTLSFiles(result, cfg); err != nil {
		return nil, err
	}
	if strings.EqualFold(cfg.SSLMode, "require") {
		result.InsecureSkipVerify = true
	} else if strings.EqualFold(cfg.SSLMode, "verify-ca") {
		result.InsecureSkipVerify = true
		result.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("database: server did not present a TLS certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return errors.New("database: invalid server TLS certificate")
			}
			intermediates := x509.NewCertPool()
			for _, raw := range rawCerts[1:] {
				certificate, err := x509.ParseCertificate(raw)
				if err != nil {
					return errors.New("database: invalid server TLS certificate chain")
				}
				intermediates.AddCert(certificate)
			}
			_, err = leaf.Verify(x509.VerifyOptions{Roots: result.RootCAs, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		}
	}
	return result, nil
}

func applyDatabaseTLSFiles(result *tls.Config, cfg config.Database) error {
	if cfg.SSLCA != "" {
		caPEM, err := os.ReadFile(cfg.SSLCA)
		if err != nil {
			return errors.New("database: cannot read database TLS CA file")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return errors.New("database: invalid database TLS CA file")
		}
		result.RootCAs = roots
	}
	if cfg.SSLCert != "" || cfg.SSLKey != "" {
		if cfg.SSLCert == "" || cfg.SSLKey == "" {
			return errors.New("database: both database TLS client certificate and key are required")
		}
		certificate, err := tls.LoadX509KeyPair(cfg.SSLCert, cfg.SSLKey)
		if err != nil {
			return errors.New("database: cannot load database TLS client certificate")
		}
		result.Certificates = []tls.Certificate{certificate}
	}
	return nil
}

func openMSSQL(cfg config.Database, name string) (*DB, error) {
	settings, err := mssqlConnectionSettings(cfg)
	if err != nil {
		return nil, err
	}
	handle := sql.OpenDB(&mssqlQueryRewriteConnector{Connector: mssqldb.NewConnectorConfig(settings)})
	return pingRemote(handle, DriverMSSQL, name, cfg)
}

func mssqlConnectionSettings(cfg config.Database) (msdsn.Config, error) {
	var dsn string
	if cfg.URL != "" && (strings.HasPrefix(strings.ToLower(cfg.URL), "server=") || strings.Contains(cfg.URL, ";")) {
		dsn = cfg.URL
	} else if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil || (u.Scheme != "sqlserver" && u.Scheme != "mssql") || u.Hostname() == "" {
			return msdsn.Config{}, errors.New("database: invalid SQL Server connection URL")
		}
		dsn = u.String()
		if u.Scheme == "mssql" {
			u.Scheme = "sqlserver"
			dsn = u.String()
		}
	} else {
		port := cfg.Port
		if port <= 0 {
			port = 1433
		}
		u := &url.URL{Scheme: "sqlserver", Host: net.JoinHostPort(cfg.Host, fmt.Sprint(port)), Path: "/" + cfg.Name}
		if cfg.User != "" {
			u.User = url.UserPassword(cfg.User, cfg.Password)
		}
		dsn = u.String()
	}
	settings, err := msdsn.Parse(dsn)
	if err != nil {
		return msdsn.Config{}, errors.New("database: cannot configure SQL Server connection")
	}
	_, hasEncrypt := settings.Parameters["encrypt"]
	_, hasTrustSetting := settings.Parameters["trustservercertificate"]
	hasURLTLSSetting := hasEncrypt || hasTrustSetting
	hasTLSFiles := cfg.SSLCA != "" || cfg.SSLCert != "" || cfg.SSLKey != ""
	if hasURLTLSSetting {
		if settings.Encryption == msdsn.EncryptionDisabled && hasTLSFiles {
			return msdsn.Config{}, errors.New("database: SQL Server TLS files cannot be used when URL encryption is disabled")
		}
		if hasEncrypt && settings.Encryption == msdsn.EncryptionRequired && !hasTrustSetting {
			settings.TrustServerCertificate = true
		}
		if hasTLSFiles {
			if settings.Encryption == msdsn.EncryptionDisabled {
				return msdsn.Config{}, errors.New("database: SQL Server TLS files require encrypted connections")
			}
			if settings.TLSConfig == nil {
				settings.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: settings.Host}
			} else {
				settings.TLSConfig = settings.TLSConfig.Clone()
				if settings.TLSConfig.MinVersion < tls.VersionTLS12 {
					settings.TLSConfig.MinVersion = tls.VersionTLS12
				}
			}
			if err := applyDatabaseTLSFiles(settings.TLSConfig, cfg); err != nil {
				return msdsn.Config{}, err
			}
			if cfg.SSLCA != "" && !hasTrustSetting {
				settings.TrustServerCertificate = false
				settings.TLSConfig.InsecureSkipVerify = false
			}
		}
		return settings, nil
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	if mode == "" {
		switch {
		case cfg.SSLCA != "":
			mode = "verify-full"
		case cfg.SSLCert != "" || cfg.SSLKey != "":
			mode = "require"
		}
	}
	if mode == "" {
		return settings, nil
	}
	if mode == "disable" {
		if hasTLSFiles {
			return msdsn.Config{}, errors.New("database: SQL Server TLS files cannot be used when TLS is disabled")
		}
		settings.Encryption = msdsn.EncryptionDisabled
		settings.TLSConfig = nil
		settings.TrustServerCertificate = false
		return settings, nil
	}
	if mode != "require" && mode != "verify-ca" && mode != "verify-full" {
		return msdsn.Config{}, errors.New("database: invalid SQL Server TLS mode")
	}
	tlsConfig, err := databaseTLSConfig(config.Database{
		SSLMode: mode,
		SSLCA:   cfg.SSLCA,
		SSLCert: cfg.SSLCert,
		SSLKey:  cfg.SSLKey,
	})
	if err != nil {
		return msdsn.Config{}, err
	}
	if settings.HostInCertificateProvided && settings.TLSConfig != nil {
		tlsConfig.ServerName = settings.TLSConfig.ServerName
	} else {
		tlsConfig.ServerName = settings.Host
	}
	settings.Encryption = msdsn.EncryptionRequired
	settings.TLSConfig = tlsConfig
	settings.TrustServerCertificate = mode == "require"
	return settings, nil
}

func pingRemote(handle *sql.DB, driver, name string, cfg config.Database) (*DB, error) {
	applyPool(handle, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), PingTimeout)
	defer cancel()
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("database: ping %s: %s connection failed", name, driver)
	}
	return &DB{DB: handle, driver: driver, name: name}, nil
}

func openLibSQL(cfg config.Database, name string) (*DB, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return nil, errors.New("database: invalid libSQL URL: use libsql://, https://, or a permitted private http:// URL without query parameters")
	}
	switch u.Scheme {
	case "libsql", "https":
	case "http":
		ctx, cancel := context.WithTimeout(context.Background(), PingTimeout)
		defer cancel()
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
		if err != nil || len(ips) == 0 {
			return nil, errors.New("database: http libSQL host must resolve only to loopback or private addresses")
		}
		for _, addr := range ips {
			ip := addr.IP
			if !ip.IsLoopback() && !ip.IsPrivate() {
				return nil, errors.New("database: http libSQL host must resolve only to loopback or private addresses")
			}
		}
	default:
		return nil, errors.New("database: invalid libSQL URL scheme")
	}
	options := []libsql.Option{}
	if cfg.Token != "" {
		options = append(options, libsql.WithAuthToken(cfg.Token))
	}
	connector, err := libsql.NewConnector(cfg.URL, options...)
	if err != nil {
		return nil, errors.New("database: cannot configure libSQL connection")
	}
	handle := sql.OpenDB(sharedTableNameConnector{Connector: connector})
	applyPool(handle, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), PingTimeout)
	defer cancel()
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("database: ping %s: libSQL connection failed", name)
	}
	return &DB{DB: handle, driver: DriverLibSQL, name: name}, nil
}

// prepareFile creates the database directory and, when the database does not
// yet exist, the file itself with the restrictive mode. Creating the file here
// rather than letting SQLite create it is what guarantees the 0640 mode: the
// driver would otherwise create it subject to the process umask.
func prepareFile(dir, file string) (string, error) {
	if dir == "" {
		return "", errors.New("database: empty database directory")
	}
	return prepareFilePath(filepath.Join(dir, file))
}

func prepareFilePath(path string) (string, error) {
	dir := filepath.Dir(path)
	if path == "" || dir == "." {
		return "", errors.New("database: invalid SQLite file path")
	}
	if err := os.MkdirAll(dir, DirMode); err != nil {
		return "", fmt.Errorf("database: create database directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, FileMode)
	if err != nil {
		return "", errors.New("database: cannot create SQLite file")
	}
	if err := f.Close(); err != nil {
		return "", errors.New("database: cannot close SQLite file")
	}
	return path, nil
}

func configuredSQLitePath(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("database: invalid SQLite file URL")
	}
	if parsed.Scheme == "" {
		if !filepath.IsAbs(raw) {
			return "", errors.New("database: SQLite file path must be absolute")
		}
		return filepath.Clean(raw), nil
	}
	if parsed.Scheme != "file" || (parsed.Host != "" && parsed.Host != "localhost") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("database: invalid SQLite file URL")
	}
	pathText := parsed.Path
	if runtime.GOOS == "windows" && len(pathText) >= 4 && pathText[0] == '/' && pathText[2] == ':' && pathText[3] == '/' {
		pathText = pathText[1:]
	}
	path := filepath.FromSlash(pathText)
	if !filepath.IsAbs(path) {
		return "", errors.New("database: SQLite file URL must contain an absolute path")
	}
	return filepath.Clean(path), nil
}

// sqliteDSN builds the modernc.org/sqlite connection string for path.
//
// Each _pragma value is executed verbatim as a PRAGMA statement by the driver,
// in the order given:
//
//   - journal_mode(WAL) enables write-ahead logging so readers never block the
//     writer. It is persistent, but it is set on every connection because a
//     freshly created database starts in rollback-journal mode.
//   - foreign_keys(1) enforces the referential integrity the schema declares.
//     SQLite defaults this OFF per connection, so it must be set every time.
//   - busy_timeout blocks a contended writer instead of failing immediately.
//
// The path is carried in the URL Path component so that a directory name
// containing a query or fragment character cannot terminate the DSN early and
// smuggle in extra pragmas.
func sqliteDSN(path string) string {
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", SQLiteBusyTimeout))
	u := url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}
	return u.String()
}

// applyPool applies the PART 10 pool settings, substituting the documented
// default for any value server.yml left unset.
//
// NOTE for SQLite: a MaxOpenConns above one is correct and useful under WAL —
// readers run concurrently with the writer. Writes still serialize inside
// SQLite, so the surplus connections buy read concurrency, not write
// throughput. The configured value is honoured as-is rather than being clamped
// to one, because the same setting governs the remote drivers.
func applyPool(handle poolSetter, cfg config.Database) {
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenConns
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = DefaultMaxIdleConns
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	lifetime := cfg.ConnMaxLifetime.Duration()
	if lifetime <= 0 {
		lifetime = DefaultConnMaxLifetime
	}
	idleTime := cfg.ConnMaxIdleTime.Duration()
	if idleTime <= 0 {
		idleTime = DefaultConnMaxIdleTime
	}

	handle.SetMaxOpenConns(maxOpen)
	handle.SetMaxIdleConns(maxIdle)
	handle.SetConnMaxLifetime(lifetime)
	handle.SetConnMaxIdleTime(idleTime)
}

// poolSetter is the subset of *sql.DB that applyPool needs, so the pool
// resolution can be tested without opening a database.
type poolSetter interface {
	SetMaxOpenConns(int)
	SetMaxIdleConns(int)
	SetConnMaxLifetime(time.Duration)
	SetConnMaxIdleTime(time.Duration)
}
