package database

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/webappsgo/redxt/src/config"
)

// sqliteConfig is the minimal configuration every test opens with.
func sqliteConfig() config.Database {
	return config.Database{Type: DriverSQLite}
}

// openTestDB opens a throwaway SQLite database in the test's temp directory
// and registers its cleanup.
func openTestDB(t *testing.T) *DB {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(sqliteConfig(), dir, "test.db", "test")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return db
}

func TestOpenSQLite(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(sqliteConfig(), dir, "test.db", "test")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	if got := db.Driver(); got != DriverSQLite {
		t.Errorf("Driver() = %q, want %q", got, DriverSQLite)
	}
	if got := db.Name(); got != "test" {
		t.Errorf("Name() = %q, want %q", got, "test")
	}
	if !db.IsSQLite() {
		t.Error("IsSQLite() = false, want true")
	}
	if want := filepath.Join(dir, "test.db"); db.Path() != want {
		t.Errorf("Path() = %q, want %q", db.Path(), want)
	}
	if _, err := os.Stat(db.Path()); err != nil {
		t.Errorf("database file not created: %v", err)
	}
}

func TestOpenReadOnlyServerRequiresExistingDatabaseAndRejectsWrites(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenReadOnlyServer(sqliteConfig(), dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenReadOnlyServer() for a missing store = %v, want not-exist", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("read-only open removed or changed the existing directory: %v", err)
	}
	created, err := OpenServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenServer() setup: %v", err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := OpenReadOnlyServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenReadOnlyServer(): %v", err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE forbidden_write (id INTEGER)`); err == nil {
		t.Fatal("read-only server database accepted a write")
	}
}

func TestOpenReadOnlyServerFollowsDatabaseSymlinkWithoutLosingLinkPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.db")
	link := filepath.Join(dir, ServerDBFile)
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatalf("create database target: %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	db, err := OpenReadOnlyServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenReadOnlyServer() through symlink: %v", err)
	}
	defer func() { _ = db.Close() }()
	if db.Path() != link {
		t.Fatalf("Path() = %q, want symlink path %q", db.Path(), link)
	}
	if _, err := db.Exec(`CREATE TABLE forbidden_write (id INTEGER)`); err == nil {
		t.Fatal("read-only linked database accepted a write")
	}
}

func TestSQLiteFilePathUsesConfiguredURLAndSiblingUsersStore(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "configured-server.db")
	cfg := sqliteConfig()
	cfg.URL = serverPath
	gotServer, err := SQLiteFilePath(cfg, filepath.Join(dir, "default"), ServerDBFile)
	if err != nil {
		t.Fatalf("SQLiteFilePath(server): %v", err)
	}
	gotUsers, err := SQLiteFilePath(cfg, filepath.Join(dir, "default"), UsersDBFile)
	if err != nil {
		t.Fatalf("SQLiteFilePath(users): %v", err)
	}
	if gotServer != serverPath || gotUsers != filepath.Join(dir, UsersDBFile) {
		t.Fatalf("SQLite paths = %q and %q, want %q and %q", gotServer, gotUsers, serverPath, filepath.Join(dir, UsersDBFile))
	}
}

// TestOpenCreatesDirectory covers the mkdir -p behaviour: a nested data
// directory that does not exist yet must be created rather than failing the
// first start.
func TestOpenCreatesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "db")
	db, err := Open(sqliteConfig(), dir, "test.db", "test")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat dir: %v", err)
	}
	// The process umask can only remove bits, so the assertion is that no bit
	// beyond the requested mode is present. Testing for exact equality would
	// fail on a host running a stricter umask than the usual 022.
	if perm := info.Mode().Perm(); perm&^DirMode != 0 {
		t.Errorf("directory mode = %04o, want no bits beyond %04o", perm, DirMode)
	}

	fi, err := os.Stat(db.Path())
	if err != nil {
		t.Fatalf("Stat file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm&^FileMode != 0 {
		t.Errorf("file mode = %04o, want no bits beyond %04o", perm, FileMode)
	}
}

// TestOpenPragmas verifies the DSN pragmas actually took effect on the
// connection rather than merely being present in the DSN string. WAL and
// foreign key enforcement are correctness requirements, not tuning.
func TestOpenPragmas(t *testing.T) {
	db := openTestDB(t)

	var journal string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if !strings.EqualFold(journal, "wal") {
		t.Errorf("journal_mode = %q, want wal", journal)
	}

	var fk int
	if err := db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Errorf("foreign_keys = %d, want 1", fk)
	}
}

// TestOpenUnavailableDriver covers the requirement that a configured but
// uncompiled driver reports a clear error instead of silently falling back to
// SQLite or returning a non-functional handle.
func TestOpenUnavailableDriver(t *testing.T) {
	tests := []struct {
		name   string
		driver string
	}{
		{name: "mongodb", driver: "mongodb"},
		{name: "unknown", driver: "cassandra"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Database{Type: tt.driver}
			db, err := Open(cfg, t.TempDir(), "test.db", "test")
			if err == nil {
				_ = db.Close()
				t.Fatal("Open succeeded, want ErrDriverUnavailable")
			}
			if !errors.Is(err, ErrDriverUnavailable) {
				t.Errorf("Open error = %v, want ErrDriverUnavailable", err)
			}
		})
	}
}

func TestOpenLibSQLRejectsUnsafeOrMalformedURLs(t *testing.T) {
	tests := []string{
		"https://db.example/redxt?tls=1",
		"https://user@db.example/redxt",
		"ftp://db.example/redxt",
		"http://example.com/redxt",
	}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			_, err := Open(config.Database{Type: DriverLibSQL, URL: raw}, t.TempDir(), "server.db", "server")
			if err == nil {
				t.Fatal("Open succeeded for invalid libSQL URL")
			}
			if strings.Contains(err.Error(), raw) {
				t.Fatalf("error leaked URL: %v", err)
			}
		})
	}
}

func TestMSSQLConnectionSettingsApplyCanonicalTLS(t *testing.T) {
	caFile, certFile, keyFile := writeDatabaseTLSFixture(t)

	tests := []struct {
		name   string
		config config.Database
		check  func(t *testing.T, settings msdsn.Config)
	}{
		{
			name: "field mode require",
			config: config.Database{
				Type:    DriverMSSQL,
				URL:     "sqlserver://db.example.test/redxt",
				SSLMode: "require",
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if settings.Encryption != msdsn.EncryptionRequired || settings.TLSConfig == nil || !settings.TLSConfig.InsecureSkipVerify {
					t.Fatalf("require TLS settings = encryption %d, TLS config %+v", settings.Encryption, settings.TLSConfig)
				}
			},
		},
		{
			name: "field CA verifies hostname and sends client certificate",
			config: config.Database{
				Type:    DriverMSSQL,
				URL:     "sqlserver://db.example.test/redxt",
				SSLMode: "verify-full",
				SSLCA:   caFile,
				SSLCert: certFile,
				SSLKey:  keyFile,
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if settings.Encryption != msdsn.EncryptionRequired || settings.TLSConfig == nil || settings.TLSConfig.InsecureSkipVerify {
					t.Fatalf("verify-full TLS settings = encryption %d, TLS config %+v", settings.Encryption, settings.TLSConfig)
				}
				if settings.TLSConfig.ServerName != "db.example.test" || settings.TLSConfig.RootCAs == nil || len(settings.TLSConfig.Certificates) != 1 {
					t.Fatalf("verify-full TLS config omitted hostname, CA, or client certificate: %+v", settings.TLSConfig)
				}
			},
		},
		{
			name: "field verify-ca skips hostname verification",
			config: config.Database{
				Type:    DriverMSSQL,
				URL:     "sqlserver://db.example.test/redxt",
				SSLMode: "verify-ca",
				SSLCA:   caFile,
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if settings.TLSConfig == nil || !settings.TLSConfig.InsecureSkipVerify || settings.TLSConfig.VerifyPeerCertificate == nil {
					t.Fatalf("verify-ca TLS config does not verify the chain without hostname validation: %+v", settings.TLSConfig)
				}
			},
		},
		{
			name: "URL encrypt option overrides config mode",
			config: config.Database{
				Type:    DriverMSSQL,
				URL:     "sqlserver://db.example.test/redxt?encrypt=false",
				SSLMode: "require",
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if settings.Encryption != msdsn.EncryptionOff || settings.TLSConfig == nil || settings.TLSConfig.ServerName != "db.example.test" {
					t.Fatalf("URL encryption setting was overridden: encryption %d, TLS config %+v", settings.Encryption, settings.TLSConfig)
				}
			},
		},
		{
			name: "URL encrypt true defaults to unverified TLS",
			config: config.Database{
				Type: DriverMSSQL,
				URL:  "sqlserver://db.example.test/redxt?encrypt=true",
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if settings.Encryption != msdsn.EncryptionRequired || !settings.TrustServerCertificate {
					t.Fatalf("encrypt=true defaults = encryption %d, trust server certificate %t", settings.Encryption, settings.TrustServerCertificate)
				}
			},
		},
		{
			name: "URL encrypt true with configured CA verifies server",
			config: config.Database{
				Type:  DriverMSSQL,
				URL:   "sqlserver://db.example.test/redxt?encrypt=true",
				SSLCA: caFile,
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if settings.Encryption != msdsn.EncryptionRequired || settings.TrustServerCertificate || settings.TLSConfig == nil || settings.TLSConfig.InsecureSkipVerify || settings.TLSConfig.RootCAs == nil {
					t.Fatalf("configured CA did not enable verification: encryption %d, trust server certificate %t, TLS config %+v", settings.Encryption, settings.TrustServerCertificate, settings.TLSConfig)
				}
			},
		},
		{
			name: "explicit URL trust setting takes precedence over configured CA",
			config: config.Database{
				Type:  DriverMSSQL,
				URL:   "sqlserver://db.example.test/redxt?encrypt=true&trustservercertificate=true",
				SSLCA: caFile,
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if !settings.TrustServerCertificate {
					t.Fatal("explicit URL trustservercertificate=true was overridden by configured CA")
				}
			},
		},
		{
			name: "explicit URL trust false preserves verification",
			config: config.Database{
				Type: DriverMSSQL,
				URL:  "sqlserver://db.example.test/redxt?encrypt=true&trustservercertificate=false",
			},
			check: func(t *testing.T, settings msdsn.Config) {
				t.Helper()
				if settings.TrustServerCertificate || settings.TLSConfig == nil || settings.TLSConfig.InsecureSkipVerify {
					t.Fatalf("explicit trustservercertificate=false did not preserve verification: trust server certificate %t, TLS config %+v", settings.TrustServerCertificate, settings.TLSConfig)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings, err := mssqlConnectionSettings(test.config)
			if err != nil {
				t.Fatalf("mssqlConnectionSettings: %v", err)
			}
			test.check(t, settings)
		})
	}
}

func TestMSSQLConnectionSettingsRejectTLSFilesWhenURLDisablesEncryption(t *testing.T) {
	caFile, _, _ := writeDatabaseTLSFixture(t)
	_, err := mssqlConnectionSettings(config.Database{
		Type:  DriverMSSQL,
		URL:   "sqlserver://db.example.test/redxt?encrypt=disable",
		SSLCA: caFile,
	})
	if err == nil || !strings.Contains(err.Error(), "TLS files") {
		t.Fatalf("mssqlConnectionSettings error = %v, want disabled encryption conflict", err)
	}
}

func writeDatabaseTLSFixture(t *testing.T) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TLS fixture key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("generate TLS fixture serial: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "redxt database fixture"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create TLS fixture certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal TLS fixture key: %v", err)
	}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	for path, data := range map[string][]byte{caFile: certPEM, certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write TLS fixture %s: %v", filepath.Base(path), err)
		}
	}
	return caFile, certFile, keyFile
}

// TestOpenErrorOmitsCredentials guards the rule that a connection error never
// leaks the configured password into a log line.
func TestOpenErrorOmitsCredentials(t *testing.T) {
	cfg := config.Database{
		Type:     DriverPostgres,
		Host:     "db.internal",
		User:     "redxt",
		Password: "hunter2-super-secret",
		URL:      "postgres://redxt:hunter2-super-secret@db.internal/redxt",
	}
	_, err := Open(cfg, t.TempDir(), "test.db", "test")
	if err == nil {
		t.Fatal("Open succeeded, want error")
	}
	msg := err.Error()
	for _, leak := range []string{cfg.Password, cfg.URL, cfg.Host, cfg.User} {
		if strings.Contains(msg, leak) {
			t.Errorf("error message leaks %q: %s", leak, msg)
		}
	}
}

func TestOpenServerAndUsers(t *testing.T) {
	dir := t.TempDir()

	server, err := OpenServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = server.Close() }()

	users, err := OpenUsers(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	defer func() { _ = users.Close() }()

	if want := filepath.Join(dir, ServerDBFile); server.Path() != want {
		t.Errorf("server path = %q, want %q", server.Path(), want)
	}
	if want := filepath.Join(dir, UsersDBFile); users.Path() != want {
		t.Errorf("users path = %q, want %q", users.Path(), want)
	}
	if server.Path() == users.Path() {
		t.Error("server and users databases share a file")
	}
}

func TestOpenSQLiteUsesConfiguredFileAndSiblingUsersFile(t *testing.T) {
	configured := filepath.Join(t.TempDir(), "custom", "server-store.db")
	cfg := config.Database{Type: DriverSQLite, URL: (&url.URL{Scheme: "file", Path: configured}).String()}
	server, err := OpenServer(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = server.Close() }()
	users, err := OpenUsers(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	defer func() { _ = users.Close() }()
	if server.Path() != configured {
		t.Fatalf("server path = %q, want configured path %q", server.Path(), configured)
	}
	if want := filepath.Join(filepath.Dir(configured), UsersDBFile); users.Path() != want {
		t.Fatalf("users path = %q, want sibling path %q", users.Path(), want)
	}
	if server.Path() == users.Path() {
		t.Fatal("server and users databases share a file")
	}
}

func TestOpenSQLiteRejectsInvalidConfiguredURLWithoutDefaultFallback(t *testing.T) {
	dir := t.TempDir()
	for _, raw := range []string{"relative/server.db", "postgres://db.example/redxt", "file://remote.example/db/server.db"} {
		t.Run(raw, func(t *testing.T) {
			_, err := Open(config.Database{Type: DriverSQLite, URL: raw}, dir, ServerDBFile, "server")
			if err == nil {
				t.Fatal("Open succeeded with invalid SQLite URL")
			}
			if strings.Contains(err.Error(), raw) {
				t.Fatalf("error exposed configured URL: %v", err)
			}
			if _, statErr := os.Stat(filepath.Join(dir, ServerDBFile)); !os.IsNotExist(statErr) {
				t.Fatalf("invalid URL fell back to default database file: %v", statErr)
			}
		})
	}
}

// TestSQLiteDSN checks that the DSN is a well-formed URL carrying exactly the
// three required pragmas, and that a path containing URL metacharacters is
// escaped rather than being able to smuggle in a fourth pragma.
func TestSQLiteDSN(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{name: "plain", path: "/var/lib/redxt/server.db"},
		{name: "spaces", path: "/var/lib/my data/server.db"},
		{name: "query metachar", path: "/var/lib/x?_pragma=synchronous(OFF)/server.db"},
		{name: "fragment metachar", path: "/var/lib/x#frag/server.db"},
		{name: "ampersand", path: "/var/lib/a&b/server.db"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dsn := sqliteDSN(tt.path)

			u, err := url.Parse(dsn)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", dsn, err)
			}
			if u.Path != tt.path {
				t.Errorf("parsed path = %q, want %q", u.Path, tt.path)
			}

			q, err := url.ParseQuery(u.RawQuery)
			if err != nil {
				t.Fatalf("ParseQuery: %v", err)
			}
			pragmas := q["_pragma"]
			if len(pragmas) != 3 {
				t.Fatalf("got %d pragmas %v, want 3", len(pragmas), pragmas)
			}
			want := map[string]bool{
				"journal_mode(WAL)": false,
				"foreign_keys(1)":   false,
			}
			for _, p := range pragmas {
				if _, ok := want[p]; ok {
					want[p] = true
				}
				if strings.Contains(p, "synchronous") {
					t.Errorf("path smuggled a pragma: %q", p)
				}
			}
			for p, seen := range want {
				if !seen {
					t.Errorf("missing pragma %q in %v", p, pragmas)
				}
			}
		})
	}
}

// fakePool records the pool settings applied to it.
type fakePool struct {
	maxOpen     int
	maxIdle     int
	maxLifetime time.Duration
	maxIdleTime time.Duration
}

func (f *fakePool) SetMaxOpenConns(n int)              { f.maxOpen = n }
func (f *fakePool) SetMaxIdleConns(n int)              { f.maxIdle = n }
func (f *fakePool) SetConnMaxLifetime(d time.Duration) { f.maxLifetime = d }
func (f *fakePool) SetConnMaxIdleTime(d time.Duration) { f.maxIdleTime = d }

func TestApplyPool(t *testing.T) {
	tests := []struct {
		name            string
		cfg             config.Database
		wantMaxOpen     int
		wantMaxIdle     int
		wantMaxLifetime time.Duration
		wantMaxIdleTime time.Duration
	}{
		{
			name:            "defaults on empty config",
			cfg:             config.Database{},
			wantMaxOpen:     DefaultMaxOpenConns,
			wantMaxIdle:     DefaultMaxIdleConns,
			wantMaxLifetime: DefaultConnMaxLifetime,
			wantMaxIdleTime: DefaultConnMaxIdleTime,
		},
		{
			name: "configured values win",
			cfg: config.Database{
				MaxOpenConns:    40,
				MaxIdleConns:    9,
				ConnMaxLifetime: config.Duration(10 * time.Minute),
				ConnMaxIdleTime: config.Duration(2 * time.Minute),
			},
			wantMaxOpen:     40,
			wantMaxIdle:     9,
			wantMaxLifetime: 10 * time.Minute,
			wantMaxIdleTime: 2 * time.Minute,
		},
		{
			name:            "negative values fall back to defaults",
			cfg:             config.Database{MaxOpenConns: -1, MaxIdleConns: -1},
			wantMaxOpen:     DefaultMaxOpenConns,
			wantMaxIdle:     DefaultMaxIdleConns,
			wantMaxLifetime: DefaultConnMaxLifetime,
			wantMaxIdleTime: DefaultConnMaxIdleTime,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p fakePool
			applyPool(&p, tt.cfg)
			if p.maxOpen != tt.wantMaxOpen {
				t.Errorf("maxOpen = %d, want %d", p.maxOpen, tt.wantMaxOpen)
			}
			if p.maxIdle != tt.wantMaxIdle {
				t.Errorf("maxIdle = %d, want %d", p.maxIdle, tt.wantMaxIdle)
			}
			if p.maxLifetime != tt.wantMaxLifetime {
				t.Errorf("maxLifetime = %v, want %v", p.maxLifetime, tt.wantMaxLifetime)
			}
			if p.maxIdleTime != tt.wantMaxIdleTime {
				t.Errorf("maxIdleTime = %v, want %v", p.maxIdleTime, tt.wantMaxIdleTime)
			}
		})
	}
}

// TestCloseNil covers the nil-safe Close, which lets a shutdown path close
// both handles without first checking whether each one was opened.
func TestCloseNil(t *testing.T) {
	var db *DB
	if err := db.Close(); err != nil {
		t.Errorf("Close on nil DB = %v, want nil", err)
	}
}
