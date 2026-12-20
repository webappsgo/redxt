package database

import (
	"context"
	"database/sql/driver"
	"testing"
)

type tableCaptureConnector struct {
	query string
}

func (c *tableCaptureConnector) Connect(context.Context) (driver.Conn, error) {
	return tableCaptureConn{query: &c.query}, nil
}

func (*tableCaptureConnector) Driver() driver.Driver { return nil }

type tableCaptureConn struct {
	query *string
}

func (c tableCaptureConn) Prepare(query string) (driver.Stmt, error) {
	*c.query = query
	return nil, nil
}

func (c tableCaptureConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	*c.query = query
	return nil, nil
}

func (tableCaptureConn) Close() error { return nil }

func (tableCaptureConn) Begin() (driver.Tx, error) { return nil, nil }

func TestSharedTableNameConnectorRewritesLibSQLQueries(t *testing.T) {
	connector := &tableCaptureConnector{}
	conn, err := (sharedTableNameConnector{Connector: connector}).Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Prepare("SELECT id FROM admins JOIN admin_sessions ON admin_sessions.admin_id = admins.id"); err != nil {
		t.Fatal(err)
	}
	const want = "SELECT id FROM usr_admins JOIN srv_admin_sessions ON srv_admin_sessions.admin_id = usr_admins.id"
	if connector.query != want {
		t.Fatalf("prepared query = %q, want %q", connector.query, want)
	}
	if _, ok := conn.(driver.ExecerContext); !ok {
		t.Fatal("wrapped connection does not preserve context-aware execution")
	}
	if _, err := conn.(driver.ExecerContext).ExecContext(context.Background(), "DELETE FROM admins WHERE id = ?", nil); err != nil {
		t.Fatal(err)
	}
	if connector.query != "DELETE FROM usr_admins WHERE id = ?" {
		t.Fatalf("executed query = %q, want rewritten table name", connector.query)
	}
}
