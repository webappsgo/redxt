package startup

import (
	"reflect"
	"testing"

	"github.com/webappsgo/redxt/src/database"
)

func TestClusterConfigValuesPreservesEveryDottedSetting(t *testing.T) {
	snapshot := database.ClusterConfigSnapshot{
		Version: 7,
		Entries: []database.ClusterConfigEntry{
			{Key: "server.branding.title", Value: `"Redxt"`, Revision: 2},
			{Key: "custom.section.values", Value: `[1,2]`, Revision: 1},
			{Key: "assets.logo.svg", Value: `"PHN2Zy8+"`, Revision: 3},
			{Key: "assets.deleted.svg", Value: `null`, Revision: 4},
		},
	}
	want := map[string]string{
		"server.branding.title": `"Redxt"`,
		"custom.section.values": `[1,2]`,
	}
	if got := clusterConfigValues(snapshot); !reflect.DeepEqual(got, want) {
		t.Fatalf("clusterConfigValues() = %#v, want %#v", got, want)
	}
}
