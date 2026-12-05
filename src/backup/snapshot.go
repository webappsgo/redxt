package backup

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

func projectTempDir() (string, error) {
	base := filepath.Join(os.TempDir(), paths.ProjectOrg())
	if err := os.MkdirAll(base, 0o750); err != nil {
		return "", fmt.Errorf("backup: create temporary directory root: %w", err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName()+"-")
	if err != nil {
		return "", fmt.Errorf("backup: create temporary directory: %w", err)
	}
	return dir, nil
}

func snapshotSQLite(path string) ([]byte, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("backup: stat database %s: %w", filepath.Base(path), err)
	}
	tempDir, err := projectTempDir()
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	destination := filepath.Join(tempDir, "snapshot.db")
	db, err := sql.Open(database.DriverSQLite, path)
	if err != nil {
		return nil, fmt.Errorf("backup: open database %s: %w", filepath.Base(path), err)
	}
	defer func() { _ = db.Close() }()

	quotedPath := "'" + strings.ReplaceAll(destination, "'", "''") + "'"
	if _, err := db.Exec("VACUUM INTO " + quotedPath); err != nil {
		return nil, fmt.Errorf("backup: snapshot database %s: %w", filepath.Base(path), err)
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return nil, fmt.Errorf("backup: protect database snapshot: %w", err)
	}
	data, err := os.ReadFile(destination)
	if err != nil {
		return nil, fmt.Errorf("backup: read database snapshot %s: %w", filepath.Base(path), err)
	}
	return data, nil
}

func snapshotSQLiteIfPresent(path string) ([]byte, bool, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, fmt.Errorf("backup: stat database %s: %w", filepath.Base(path), err)
	}
	data, err := snapshotSQLite(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func snapshotServerSQLite(path string) ([]byte, []byte, bool, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil, false, nil
	} else if err != nil {
		return nil, nil, false, fmt.Errorf("backup: stat database %s: %w", filepath.Base(path), err)
	}
	tempDir, err := projectTempDir()
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	destination := filepath.Join(tempDir, "snapshot.db")
	db, err := sql.Open(database.DriverSQLite, path)
	if err != nil {
		return nil, nil, false, fmt.Errorf("backup: open database %s: %w", filepath.Base(path), err)
	}
	defer func() { _ = db.Close() }()
	quotedPath := "'" + strings.ReplaceAll(destination, "'", "''") + "'"
	if _, err := db.Exec("VACUUM INTO " + quotedPath); err != nil {
		return nil, nil, false, fmt.Errorf("backup: snapshot database %s: %w", filepath.Base(path), err)
	}
	if err := os.Chmod(destination, 0o600); err != nil {
		return nil, nil, false, fmt.Errorf("backup: protect database snapshot: %w", err)
	}
	data, err := os.ReadFile(destination)
	if err != nil {
		return nil, nil, false, err
	}
	snapshotDB, err := sql.Open(database.DriverSQLite, destination)
	if err != nil {
		return nil, nil, false, fmt.Errorf("backup: open server database snapshot: %w", err)
	}
	defer func() { _ = snapshotDB.Close() }()
	secrets, err := exportAppSecrets(context.Background(), snapshotDB)
	if err != nil {
		return nil, nil, false, err
	}
	return data, secrets, true, nil
}
