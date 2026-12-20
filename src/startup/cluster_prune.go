package startup

import (
	"context"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
)

func (s *Server) pruneClusterNodes(ctx context.Context, nodeID string) error {
	if s.ServerDB == nil || !clusterModeConfigured(s.Config) {
		return nil
	}
	threshold := s.Config.Server.Cluster.PruneAfter.Duration()
	if threshold == 0 {
		return nil
	}
	nodes, err := database.ListNodes(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	primary, ok := database.PrimaryNodeAt(nodes, now)
	if s.ServerDB.Driver() == database.DriverPostgres {
		primary, ok, err = database.ElectClusterPrimary(ctx, s.ServerDB, now)
		if err != nil {
			return err
		}
	}
	if !ok || primary.ID != nodeID {
		return nil
	}
	removed, err := database.PruneStaleNodes(ctx, s.ServerDB, now.Add(-threshold), primary.ID)
	if err != nil {
		return err
	}
	for _, node := range removed {
		s.Log.Audit(logging.AuditEntry{
			Event: "cluster.node_pruned", Category: logging.CategoryCluster,
			Severity: logging.SeverityWarn,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "cluster_prune"},
			Target:   &logging.AuditTarget{Type: "cluster_node", ID: node.ID},
			Details: map[string]any{
				"node_id": node.ID, "last_heartbeat": node.LastSeen.UTC().Format(time.RFC3339Nano),
				"threshold": threshold.String(),
			},
			Result: logging.ResultSuccess,
		})
	}
	return nil
}

func clusterModeConfigured(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	databaseType := cfg.Server.Database.Type
	sharedDatabase := databaseType == "postgres" || databaseType == "mysql" || databaseType == "mssql"
	sharedCache := cfg.Server.Cache.Type == "valkey" || cfg.Server.Cache.Type == "redis"
	return sharedDatabase && sharedCache
}
