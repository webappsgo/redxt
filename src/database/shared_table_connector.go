package database

import (
	"context"
	"database/sql/driver"
)

type sharedTableNameConnector struct {
	driver.Connector
}

func (c sharedTableNameConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := conn.(driver.ConnBeginTx); ok {
		return sharedTableNameConnBeginTx{sharedTableNameConn: sharedTableNameConn{Conn: conn}}, nil
	}
	return sharedTableNameConn{Conn: conn}, nil
}

type sharedTableNameConn struct {
	driver.Conn
}

func (c sharedTableNameConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(rewriteSharedTableNames(query))
}

func (c sharedTableNameConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	query = rewriteSharedTableNames(query)
	if conn, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return conn.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c sharedTableNameConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if conn, ok := c.Conn.(driver.ExecerContext); ok {
		return conn.ExecContext(ctx, rewriteSharedTableNames(query), args)
	}
	return nil, driver.ErrSkip
}

func (c sharedTableNameConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if conn, ok := c.Conn.(driver.QueryerContext); ok {
		return conn.QueryContext(ctx, rewriteSharedTableNames(query), args)
	}
	return nil, driver.ErrSkip
}

func (c sharedTableNameConn) CheckNamedValue(value *driver.NamedValue) error {
	if conn, ok := c.Conn.(driver.NamedValueChecker); ok {
		return conn.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

func (c sharedTableNameConn) ResetSession(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.SessionResetter); ok {
		return conn.ResetSession(ctx)
	}
	return driver.ErrSkip
}

type sharedTableNameConnBeginTx struct {
	sharedTableNameConn
}

func (c sharedTableNameConnBeginTx) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, options)
}
