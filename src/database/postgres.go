package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/webappsgo/redxt/src/config"
)

var (
	postgresIntegerPrimaryKey = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY(?:\s+AUTOINCREMENT)?\b`)
	postgresIntegerType       = regexp.MustCompile(`(?i)\bINTEGER\b`)
	postgresBlobType          = regexp.MustCompile(`(?i)\bBLOB\b`)
	postgresEpochDefault      = regexp.MustCompile(`(?i)strftime\(\s*'%s'\s*,\s*'now'\s*\)`)
	postgresAdminPasskeyUUID  = regexp.MustCompile(`(?i)lower\(printf\('%08x-0000-4000-8000-%012x',\s*admin_id,\s*id\)\)`)
	postgresAddColumn         = regexp.MustCompile(`(?i)^(\s*ALTER\s+TABLE\s+[^\s]+\s+ADD\s+COLUMN)(\s+)`)
	postgresAddColumnGuarded  = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+[^\s]+\s+ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\b`)
	postgresInsertTable       = regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\b`)
)

var postgresGeneratedIDTables = map[string]struct{}{
	"admins":                {},
	"admin_sessions":        {},
	"boot_asset_audit":      {},
	"boot_assets":           {},
	"custom_domains":        {},
	"dnssec_keys":           {},
	"invitations":           {},
	"org_dhcp_leases":       {},
	"org_dhcp_reservations": {},
	"org_dhcp_scopes":       {},
	"org_boot_profiles":     {},
	"organizations":         {},
	"passkeys":              {},
	"records":               {},
	"tokens":                {},
	"user_sessions":         {},
	"users":                 {},
	"zones":                 {},
}

func openPostgres(cfg config.Database, name string) (*DB, error) {
	dsn, err := postgresDSN(cfg)
	if err != nil {
		return nil, err
	}
	pgConfig, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("database: invalid PostgreSQL connection settings")
	}
	connector := stdlib.GetConnector(*pgConfig)
	handle := sql.OpenDB(&queryRewriteConnector{Connector: connector})
	applyPool(handle, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), PingTimeout)
	defer cancel()
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("database: ping %s: PostgreSQL connection failed", name)
	}
	return &DB{DB: handle, driver: DriverPostgres, name: name}, nil
}

func postgresDSN(cfg config.Database) (string, error) {
	if cfg.URL != "" {
		trimmed := strings.TrimSpace(cfg.URL)
		if strings.Contains(trimmed, "://") {
			u, err := url.Parse(trimmed)
			if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Fragment != "" {
				return "", errors.New("database: invalid PostgreSQL URL")
			}
			query := u.Query()
			if _, exists := query["sslmode"]; !exists {
				query.Set("sslmode", postgresSSLMode(cfg.SSLMode))
			}
			if cfg.SSLCA != "" {
				query.Set("sslrootcert", cfg.SSLCA)
			}
			if cfg.SSLCert != "" {
				query.Set("sslcert", cfg.SSLCert)
			}
			if cfg.SSLKey != "" {
				query.Set("sslkey", cfg.SSLKey)
			}
			u.RawQuery = query.Encode()
			return u.String(), nil
		}
		if !strings.Contains(trimmed, "=") {
			return "", errors.New("database: invalid PostgreSQL connection string")
		}
	}

	if cfg.Host == "" || cfg.Name == "" || cfg.User == "" {
		return "", errors.New("database: PostgreSQL host, name, and user are required")
	}
	port := cfg.Port
	if port <= 0 {
		port = 5432
	}
	u := url.URL{
		Scheme: "postgresql",
		Host:   net.JoinHostPort(cfg.Host, fmt.Sprint(port)),
		Path:   "/" + cfg.Name,
		User:   url.UserPassword(cfg.User, cfg.Password),
	}
	query := url.Values{}
	query.Set("sslmode", postgresSSLMode(cfg.SSLMode))
	if cfg.SSLCA != "" {
		query.Set("sslrootcert", cfg.SSLCA)
	}
	if cfg.SSLCert != "" {
		query.Set("sslcert", cfg.SSLCert)
	}
	if cfg.SSLKey != "" {
		query.Set("sslkey", cfg.SSLKey)
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func postgresSSLMode(mode string) string {
	if strings.TrimSpace(mode) == "" {
		return "disable"
	}
	return strings.TrimSpace(mode)
}

func postgresPlaceholderQuery(query string) string {
	var out strings.Builder
	out.Grow(len(query) + 8)
	parameter := 0
	for i := 0; i < len(query); {
		switch query[i] {
		case '\'':
			end := quotedEnd(query, i, '\'')
			out.WriteString(query[i:end])
			i = end
		case '"':
			end := quotedEnd(query, i, '"')
			out.WriteString(query[i:end])
			i = end
		case '-':
			if i+1 < len(query) && query[i+1] == '-' {
				end := strings.IndexByte(query[i:], '\n')
				if end < 0 {
					out.WriteString(query[i:])
					return out.String()
				}
				end += i + 1
				out.WriteString(query[i:end])
				i = end
			} else {
				out.WriteByte(query[i])
				i++
			}
		case '/':
			if i+1 < len(query) && query[i+1] == '*' {
				end := blockCommentEnd(query, i)
				out.WriteString(query[i:end])
				i = end
			} else {
				out.WriteByte(query[i])
				i++
			}
		case '$':
			if delimiter, ok := dollarQuoteDelimiter(query[i:]); ok {
				end := strings.Index(query[i+len(delimiter):], delimiter)
				if end < 0 {
					out.WriteString(query[i:])
					return out.String()
				}
				end += i + 2*len(delimiter)
				out.WriteString(query[i:end])
				i = end
			} else {
				out.WriteByte(query[i])
				i++
			}
		case '?':
			parameter++
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(parameter))
			i++
		default:
			out.WriteByte(query[i])
			i++
		}
	}
	return out.String()
}

func quotedEnd(query string, start int, quote byte) int {
	for i := start + 1; i < len(query); i++ {
		if query[i] != quote {
			continue
		}
		if i+1 < len(query) && query[i+1] == quote {
			i++
			continue
		}
		return i + 1
	}
	return len(query)
}

func blockCommentEnd(query string, start int) int {
	depth := 1
	for i := start + 2; i < len(query); i++ {
		if i+1 >= len(query) {
			break
		}
		if query[i] == '/' && query[i+1] == '*' {
			depth++
			i++
		} else if query[i] == '*' && query[i+1] == '/' {
			depth--
			i++
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(query)
}

func dollarQuoteDelimiter(query string) (string, bool) {
	if len(query) < 2 || query[0] != '$' {
		return "", false
	}
	for i := 1; i < len(query); i++ {
		c := query[i]
		if c == '$' {
			return query[:i+1], true
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || i > 1 && c >= '0' && c <= '9' {
			continue
		}
		return "", false
	}
	return "", false
}

func postgresSchemaStatement(statement string) string {
	statement = postgresIntegerPrimaryKey.ReplaceAllString(statement, "BIGSERIAL PRIMARY KEY")
	statement = postgresIntegerType.ReplaceAllString(statement, "BIGINT")
	statement = postgresBlobType.ReplaceAllString(statement, "BYTEA")
	statement = postgresEpochDefault.ReplaceAllString(statement, "extract(epoch from now())::bigint")
	statement = postgresAdminPasskeyUUID.ReplaceAllString(statement, "lower(lpad(to_hex(admin_id), 8, '0') || '-0000-4000-8000-' || lpad(to_hex(id), 12, '0'))")
	if postgresAddColumn.MatchString(statement) && !postgresAddColumnGuarded.MatchString(statement) {
		statement = postgresAddColumn.ReplaceAllString(statement, `${1} IF NOT EXISTS${2}`)
	}
	return statement
}

type queryRewriteConnector struct {
	driver.Connector
}

func (c *queryRewriteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &queryRewriteConn{Conn: conn}, nil
}

type queryRewriteConn struct {
	driver.Conn
}

func (c *queryRewriteConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(postgresPlaceholderQuery(rewriteSharedTableNames(query)))
}

func (c *queryRewriteConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	query = postgresPlaceholderQuery(rewriteSharedTableNames(query))
	if conn, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return conn.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *queryRewriteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if conn, ok := c.Conn.(driver.ExecerContext); ok {
		if !postgresInsertNeedsID(query) {
			return conn.ExecContext(ctx, postgresPlaceholderQuery(rewriteSharedTableNames(query)), args)
		}
		return postgresInsertReturning(ctx, c.Conn, rewriteSharedTableNames(query), args)
	}
	return nil, driver.ErrSkip
}

func postgresInsertReturning(ctx context.Context, conn driver.Conn, query string, args []driver.NamedValue) (driver.Result, error) {
	queryer, ok := conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("database: PostgreSQL driver cannot retrieve generated IDs")
	}
	rows, err := queryer.QueryContext(ctx, strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(postgresPlaceholderQuery(query)), ";"))+" RETURNING id", args)
	if err != nil {
		return nil, err
	}
	var count int64
	var id int64
	for {
		values := make([]driver.Value, len(rows.Columns()))
		err := rows.Next(values)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		if len(values) != 1 {
			_ = rows.Close()
			return nil, errors.New("database: PostgreSQL generated ID has an invalid shape")
		}
		id, ok = values[0].(int64)
		if !ok {
			_ = rows.Close()
			return nil, errors.New("database: PostgreSQL generated ID has an invalid type")
		}
		count++
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var idErr error
	if count == 0 {
		idErr = sql.ErrNoRows
	}
	return postgresInsertResult{rowsAffected: count, id: id, err: idErr}, nil
}

func (c *queryRewriteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if conn, ok := c.Conn.(driver.QueryerContext); ok {
		return conn.QueryContext(ctx, postgresPlaceholderQuery(rewriteSharedTableNames(query)), args)
	}
	return nil, driver.ErrSkip
}

func (c *queryRewriteConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if conn, ok := c.Conn.(driver.ConnBeginTx); ok {
		return conn.BeginTx(ctx, opts)
	}
	return nil, driver.ErrSkip
}

func (c *queryRewriteConn) CheckNamedValue(value *driver.NamedValue) error {
	if conn, ok := c.Conn.(driver.NamedValueChecker); ok {
		return conn.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

func (c *queryRewriteConn) Ping(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.Pinger); ok {
		return conn.Ping(ctx)
	}
	return nil
}

func (c *queryRewriteConn) IsValid() bool {
	if conn, ok := c.Conn.(driver.Validator); ok {
		return conn.IsValid()
	}
	return true
}

func (c *queryRewriteConn) ResetSession(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.SessionResetter); ok {
		return conn.ResetSession(ctx)
	}
	return nil
}

type postgresInsertResult struct {
	rowsAffected int64
	id           int64
	err          error
}

func (r postgresInsertResult) RowsAffected() (int64, error) {
	return r.rowsAffected, nil
}

func (r postgresInsertResult) LastInsertId() (int64, error) {
	return r.id, r.err
}

func postgresInsertNeedsID(query string) bool {
	match := postgresInsertTable.FindStringSubmatch(query)
	if len(match) != 2 {
		return false
	}
	_, ok := postgresGeneratedIDTables[strings.ToLower(match[1])]
	return ok
}
