package database

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	ErrClusterDegraded                   = errors.New("database: secret rotation refused while a cluster node is degraded")
	ErrSecretRotationDatabaseUnavailable = errors.New("database: secret rotation health check is unavailable")
)

// CheckSecretRotationAvailability verifies that the shared database is
// reachable and no node in the cluster is currently degraded.
func CheckSecretRotationAvailability(ctx context.Context, db *DB) error {
	if db == nil || db.DB == nil {
		return fmt.Errorf("%w: no database handle", ErrSecretRotationDatabaseUnavailable)
	}
	nodes, err := ListNodes(ctx, db)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSecretRotationDatabaseUnavailable, err)
	}
	now := time.Now().UTC()
	for _, node := range nodes {
		if node.EffectiveState(now) == NodeDegraded {
			return fmt.Errorf("%w: %s", ErrClusterDegraded, node.ID)
		}
	}
	return nil
}
