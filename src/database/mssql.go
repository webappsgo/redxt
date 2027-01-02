package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var mssqlInsertTable = regexp.MustCompile(`(?i)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\b`)
var mssqlInsertValues = regexp.MustCompile(`(?i)(\bINSERT\s+INTO\s+[^;]+?\))\s+VALUES\b`)

var mssqlGeneratedIDTables = postgresGeneratedIDTables

type mssqlQueryRewriteConnector struct {
	driver.Connector
}

func (c *mssqlQueryRewriteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &mssqlQueryRewriteConn{Conn: conn}, nil
}

type mssqlQueryRewriteConn struct {
	driver.Conn
}

func (c *mssqlQueryRewriteConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(mssqlPlaceholderQuery(rewriteSharedTableNames(query)))
}

func (c *mssqlQueryRewriteConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	query = mssqlPlaceholderQuery(rewriteSharedTableNames(query))
	if conn, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return conn.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *mssqlQueryRewriteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	conn, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if !mssqlInsertNeedsID(query) {
		return conn.ExecContext(ctx, mssqlPlaceholderQuery(rewriteSharedTableNames(query)), args)
	}
	return mssqlInsertReturning(ctx, c.Conn, query, args)
}

func (c *mssqlQueryRewriteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if conn, ok := c.Conn.(driver.QueryerContext); ok {
		return conn.QueryContext(ctx, mssqlPlaceholderQuery(rewriteSharedTableNames(query)), args)
	}
	return nil, driver.ErrSkip
}

func (c *mssqlQueryRewriteConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if conn, ok := c.Conn.(driver.ConnBeginTx); ok {
		return conn.BeginTx(ctx, opts)
	}
	return nil, driver.ErrSkip
}

func (c *mssqlQueryRewriteConn) CheckNamedValue(value *driver.NamedValue) error {
	if conn, ok := c.Conn.(driver.NamedValueChecker); ok {
		return conn.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

func (c *mssqlQueryRewriteConn) Ping(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.Pinger); ok {
		return conn.Ping(ctx)
	}
	return nil
}

func (c *mssqlQueryRewriteConn) IsValid() bool {
	if conn, ok := c.Conn.(driver.Validator); ok {
		return conn.IsValid()
	}
	return true
}

func (c *mssqlQueryRewriteConn) ResetSession(ctx context.Context) error {
	if conn, ok := c.Conn.(driver.SessionResetter); ok {
		return conn.ResetSession(ctx)
	}
	return nil
}

func mssqlPlaceholderQuery(query string) string {
	var out strings.Builder
	out.Grow(len(query) + 8)
	parameter := 0
	for i := 0; i < len(query); {
		switch query[i] {
		case '\'', '"':
			end := quotedEnd(query, i, query[i])
			out.WriteString(query[i:end])
			i = end
		case '[':
			end := bracketedIdentifierEnd(query, i)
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
		case '?':
			parameter++
			out.WriteString("@p")
			out.WriteString(strconv.Itoa(parameter))
			i++
		default:
			out.WriteByte(query[i])
			i++
		}
	}
	return out.String()
}

func bracketedIdentifierEnd(query string, start int) int {
	for i := start + 1; i < len(query); i++ {
		if query[i] != ']' {
			continue
		}
		if i+1 < len(query) && query[i+1] == ']' {
			i++
			continue
		}
		return i + 1
	}
	return len(query)
}

func mssqlInsertNeedsID(query string) bool {
	match := mssqlInsertTable.FindStringSubmatch(query)
	if len(match) != 2 {
		return false
	}
	_, ok := mssqlGeneratedIDTables[strings.ToLower(match[1])]
	return ok
}

func mssqlInsertReturning(ctx context.Context, conn driver.Conn, query string, args []driver.NamedValue) (driver.Result, error) {
	queryer, ok := conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("database: SQL Server driver cannot retrieve generated IDs")
	}
	query, err := mssqlInsertReturningQuery(query)
	if err != nil {
		return nil, err
	}
	rows, err := queryer.QueryContext(ctx, mssqlPlaceholderQuery(query), args)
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
			return nil, errors.New("database: SQL Server generated ID has an invalid shape")
		}
		returnedID, ok := values[0].(int64)
		if !ok {
			_ = rows.Close()
			return nil, fmt.Errorf("database: SQL Server generated ID has type %T", values[0])
		}
		id = returnedID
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

func mssqlInsertReturningQuery(query string) (string, error) {
	query = rewriteSharedTableNames(query)
	match := mssqlInsertValues.FindStringSubmatchIndex(query)
	if len(match) != 4 {
		return "", errors.New("database: SQL Server generated ID insert has an unsupported shape")
	}
	query = query[:match[3]] + " OUTPUT INSERTED.id" + query[match[3]:]
	return query, nil
}
