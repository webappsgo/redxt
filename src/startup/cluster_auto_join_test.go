package startup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClusterJoinMaintenanceReportsHealthReason(t *testing.T) {
	server := &Server{}
	server.clusterJoinSince = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	server.clusterJoinAttempt = server.clusterJoinSince.Add(time.Second)
	server.clusterJoinAttempts = 2
	next := server.clusterJoinAttempt.Add(5 * time.Second)
	server.clusterJoinNextAttempt = &next
	server.setClusterJoinMaintenance(true)

	state := server.maintenanceHealth()
	if state == nil || state.Reason != "cluster_join" || state.Since != server.clusterJoinSince {
		t.Fatalf("maintenanceHealth() = %#v, want cluster_join maintenance", state)
	}
	if !state.SelfHealing.Enabled || state.SelfHealing.Attempts != 2 || state.SelfHealing.NextAttempt == nil || !state.SelfHealing.NextAttempt.Equal(next) {
		t.Fatalf("cluster join retry state = %#v", state.SelfHealing)
	}
	server.setClusterJoinMaintenance(false)
	if server.maintenanceHealth() != nil {
		t.Fatal("maintenanceHealth() returned cluster maintenance after enrollment cleared")
	}
}

func TestWriteClusterPrivateFileUsesPrivateAtomicReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client-ca.pem")
	if err := writeClusterPrivateFile(path, []byte("certificate")); err != nil {
		t.Fatalf("writeClusterPrivateFile: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "certificate" {
		t.Fatalf("written content = %q, %v", content, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("file mode = %04o, want 0600", info.Mode().Perm())
	}
	if err := writeClusterPrivateFile(path, []byte("replacement")); err != nil {
		t.Fatalf("atomic replacement: %v", err)
	}
	content, err = os.ReadFile(path)
	if err != nil || string(content) != "replacement" {
		t.Fatalf("replacement content = %q, %v", content, err)
	}
}
