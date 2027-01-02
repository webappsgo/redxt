package database

import (
	"context"
	"fmt"
	"time"
)

const clusterInitializationLockKey = "webappsgo/redxt/srv_config/init"

// WithClusterInitializationLock serializes a reset with cluster initialization
// for a shared PostgreSQL, MySQL, or SQL Server database.
func WithClusterInitializationLock(ctx context.Context, db *DB, action func() error) error {
	if db == nil || db.DB == nil {
		return fmt.Errorf("database: cluster initialization lock requires a database")
	}
	if action == nil {
		return fmt.Errorf("database: cluster initialization lock requires an action")
	}
	lockCtx, cancel := context.WithTimeout(ctx, TimeoutSchema)
	defer cancel()
	conn, err := db.Conn(lockCtx)
	if err != nil {
		return fmt.Errorf("database: acquire cluster initialization connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	unlock := func(context.Context) error {
		return fmt.Errorf("database: unsupported cluster initialization lock driver %q", db.Driver())
	}
	switch db.Driver() {
	case DriverPostgres:
		if _, err := conn.ExecContext(lockCtx, `SELECT pg_advisory_lock(hashtext($1))`, clusterInitializationLockKey); err != nil {
			return fmt.Errorf("database: acquire cluster initialization lock: %w", err)
		}
		unlock = func(unlockCtx context.Context) error {
			_, err := conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock(hashtext($1))`, clusterInitializationLockKey)
			return err
		}
	case DriverMySQL:
		var acquired int
		if err := conn.QueryRowContext(lockCtx, `SELECT GET_LOCK(?, 30)`, clusterInitializationLockKey).Scan(&acquired); err != nil {
			return fmt.Errorf("database: acquire cluster initialization lock: %w", err)
		}
		if acquired != 1 {
			return fmt.Errorf("database: acquire cluster initialization lock: lock was not granted")
		}
		unlock = func(unlockCtx context.Context) error {
			_, err := conn.ExecContext(unlockCtx, `SELECT RELEASE_LOCK(?)`, clusterInitializationLockKey)
			return err
		}
	case DriverMSSQL:
		var status int
		query := `DECLARE @result int; EXEC @result = sp_getapplock @Resource = @p1, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 30000; SELECT @result`
		if err := conn.QueryRowContext(lockCtx, query, clusterInitializationLockKey).Scan(&status); err != nil {
			return fmt.Errorf("database: acquire cluster initialization lock: %w", err)
		}
		if status < 0 {
			return fmt.Errorf("database: acquire cluster initialization lock: lock status %d", status)
		}
		unlock = func(unlockCtx context.Context) error {
			_, err := conn.ExecContext(unlockCtx, `EXEC sp_releaseapplock @Resource = @p1, @LockOwner = 'Session'`, clusterInitializationLockKey)
			return err
		}
	default:
		return fmt.Errorf("database: unsupported cluster initialization lock driver %q", db.Driver())
	}
	defer func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer unlockCancel()
		_ = unlock(unlockCtx)
	}()
	return action()
}
