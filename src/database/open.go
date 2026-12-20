package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"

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
	if !info.Mode().IsRegular() {
		return nil, errors.New("database: existing server database is not a regular file")
	}
	query := url.Values{}
	query.Set("mode", "ro")
	query.Add("_pragma", "foreign_keys(1)")
	query.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", SQLiteBusyTimeout))
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: query.Encode()}).String()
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
