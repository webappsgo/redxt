package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	"github.com/tursodatabase/libsql-client-go/libsql"
	"github.com/webappsgo/redxt/src/database"
	_ "modernc.org/sqlite"
)

type engine struct {
	name          string
	driver        string
	dsn           string
	timestampType string
	integerType   string
	queryPrefix   string
}

func main() {
	engines := []engine{
		{name: "sqlite", driver: "sqlite", dsn: "file:database-compatibility?mode=memory&cache=shared", timestampType: "TEXT", integerType: "INTEGER"},
		{name: "libsql", driver: "libsql", dsn: os.Getenv("REDXT_COMPAT_LIBSQL_URL"), timestampType: "TEXT", integerType: "INTEGER"},
		{name: "postgres", driver: "pgx", dsn: os.Getenv("REDXT_COMPAT_POSTGRES_URL"), timestampType: "TIMESTAMPTZ", integerType: "BIGINT", queryPrefix: "$"},
		{name: "mysql", driver: "mysql", dsn: os.Getenv("REDXT_COMPAT_MYSQL_DSN"), timestampType: "DATETIME", integerType: "BIGINT"},
		{name: "mariadb", driver: "mysql", dsn: os.Getenv("REDXT_COMPAT_MARIADB_DSN"), timestampType: "DATETIME", integerType: "BIGINT"},
		{name: "mssql", driver: "sqlserver", dsn: os.Getenv("REDXT_COMPAT_MSSQL_URL"), timestampType: "DATETIME2", integerType: "BIGINT", queryPrefix: "@p"},
	}
	for _, item := range engines {
		if item.dsn == "" {
			fail("%s connection is missing", item.name)
		}
		if err := run(item); err != nil {
			fail("%s compatibility check failed: %s", item.name, safeError(item, err))
		}
		fmt.Printf("PASS %s timestamp and epoch compatibility\n", item.name)
	}
}

func safeError(item engine, err error) string {
	message := err.Error()
	if item.dsn != "" {
		message = strings.ReplaceAll(message, item.dsn, "[redacted connection settings]")
	}
	if parsed, parseErr := url.Parse(item.dsn); parseErr == nil && parsed.User != nil {
		if password, ok := parsed.User.Password(); ok && password != "" {
			message = strings.ReplaceAll(message, password, "[redacted]")
		}
	}
	return message
}

func run(item engine) (returnErr error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, err := open(item)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil && returnErr == nil {
			returnErr = err
		}
	}()
	for {
		if err := db.PingContext(ctx); err == nil {
			break
		}
		if ctx.Err() != nil {
			return errors.New("database did not become ready before the deadline")
		}
		time.Sleep(2 * time.Second)
	}

	const table = "redxt_database_compatibility"
	if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
		return err
	}
	defer func() {
		if _, err := db.ExecContext(context.Background(), "DROP TABLE IF EXISTS "+table); err != nil && returnErr == nil {
			returnErr = err
		}
	}()
	create := "CREATE TABLE " + table + " (epoch " + item.integerType + " NOT NULL, happened_at " + item.timestampType + " NOT NULL, text_at " + textType(item.name) + " NOT NULL)"
	if _, err := db.ExecContext(ctx, create); err != nil {
		return err
	}
	if err := assertColumnType(ctx, db, item, "epoch", item.integerType); err != nil {
		return err
	}
	if err := assertColumnType(ctx, db, item, "happened_at", normalizedType(item)); err != nil {
		return err
	}
	if err := assertColumnType(ctx, db, item, "text_at", textType(item.name)); err != nil {
		return err
	}

	values := []struct {
		unix int64
		iso  string
	}{
		{unix: 2147483647, iso: "2038-01-19T03:14:07Z"},
		{unix: 2147483648, iso: "2038-01-19T03:14:08Z"},
		{unix: 2208988800, iso: "2040-01-01T00:00:00Z"},
		{unix: 253402300799, iso: "9999-12-31T23:59:59Z"},
	}
	for index, value := range values {
		at := time.Unix(value.unix, 0).UTC()
		nativeAt := any(at)
		if item.name == "sqlite" || item.name == "libsql" {
			nativeAt = at.Format(time.RFC3339)
		}
		query := "INSERT INTO " + table + " (epoch, happened_at, text_at) VALUES (" + placeholder(item, 1) + ", " + placeholder(item, 2) + ", " + placeholder(item, 3) + ")"
		if _, err := db.ExecContext(ctx, query, value.unix, nativeAt, value.iso); err != nil {
			return fmt.Errorf("insert row %d: %w", index, err)
		}
	}

	rows, err := db.QueryContext(ctx, "SELECT epoch, happened_at, text_at FROM "+table+" ORDER BY epoch")
	if err != nil {
		return err
	}
	defer func() {
		if err := rows.Close(); err != nil && returnErr == nil {
			returnErr = err
		}
	}()
	index := 0
	for rows.Next() {
		if index >= len(values) {
			return errors.New("database returned more timestamp rows than inserted")
		}
		var epoch int64
		var native any
		var text string
		if err := rows.Scan(&epoch, &native, &text); err != nil {
			return fmt.Errorf("scan row %d: %w", index, err)
		}
		want := time.Unix(values[index].unix, 0).UTC()
		if epoch != values[index].unix {
			return fmt.Errorf("row %d epoch = %d, want %d", index, epoch, values[index].unix)
		}
		if got := database.ScanTime(native); !got.Equal(want) {
			return fmt.Errorf("row %d native timestamp = %s, want %s", index, got.Format(time.RFC3339), want.Format(time.RFC3339))
		}
		if text != values[index].iso || !database.ScanTime(text).Equal(want) {
			return fmt.Errorf("row %d text timestamp did not round-trip RFC 3339 UTC", index)
		}
		index++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if index != len(values) {
		return fmt.Errorf("database returned %d timestamp rows, want %d", index, len(values))
	}
	return nil
}

func open(item engine) (*sql.DB, error) {
	if item.name == "libsql" {
		connector, err := libsql.NewConnector(item.dsn)
		if err != nil {
			return nil, err
		}
		return sql.OpenDB(connector), nil
	}
	return sql.Open(item.driver, item.dsn)
}

func textType(name string) string {
	switch name {
	case "mssql":
		return "NVARCHAR(64)"
	case "mysql", "mariadb":
		return "VARCHAR(64)"
	default:
		return "TEXT"
	}
}

func normalizedType(item engine) string {
	switch item.name {
	case "postgres":
		return "timestamp with time zone"
	case "mysql", "mariadb":
		return "datetime"
	case "mssql":
		return "datetime2"
	default:
		return "text"
	}
}

func assertColumnType(ctx context.Context, db *sql.DB, item engine, column, want string) (returnErr error) {
	var query string
	switch item.name {
	case "sqlite", "libsql":
		query = "PRAGMA table_info(" + "redxt_database_compatibility" + ")"
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer func() {
			if err := rows.Close(); err != nil && returnErr == nil {
				returnErr = err
			}
		}()
		for rows.Next() {
			var ordinal, notNull, primaryKey int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
				return err
			}
			if name == column {
				return compareType(item, column, kind, want)
			}
		}
		return fmt.Errorf("column %s was absent from SQLite metadata", column)
	case "postgres":
		query = "SELECT data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2"
		var got string
		if err := db.QueryRowContext(ctx, query, "redxt_database_compatibility", column).Scan(&got); err != nil {
			return err
		}
		return compareType(item, column, got, normalizedTypeForColumn(item, column))
	case "mysql", "mariadb":
		query = "SELECT data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?"
		var got string
		if err := db.QueryRowContext(ctx, query, "redxt_database_compatibility", column).Scan(&got); err != nil {
			return err
		}
		return compareType(item, column, got, normalizedTypeForColumn(item, column))
	case "mssql":
		query = "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = @p1 AND COLUMN_NAME = @p2"
		var got string
		if err := db.QueryRowContext(ctx, query, "redxt_database_compatibility", column).Scan(&got); err != nil {
			return err
		}
		return compareType(item, column, got, normalizedTypeForColumn(item, column))
	default:
		return fmt.Errorf("unsupported database %s", item.name)
	}
}

func normalizedTypeForColumn(item engine, column string) string {
	if column == "epoch" {
		return "bigint"
	}
	if column == "text_at" {
		switch item.name {
		case "mssql":
			return "nvarchar"
		case "mysql", "mariadb":
			return "varchar"
		default:
			return "text"
		}
	}
	return normalizedType(item)
}

func compareType(item engine, column, got, want string) error {
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("%s.%s type = %q, want %q", item.name, column, got, want)
	}
	return nil
}

func placeholder(item engine, index int) string {
	if item.queryPrefix == "" {
		return "?"
	}
	return item.queryPrefix + fmt.Sprint(index)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	os.Exit(1)
}
