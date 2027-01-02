package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDatabaseClusterLoadsCanonicalOrderAndSync(t *testing.T) {
	var document struct {
		DB DBSettings `yaml:"db"`
	}
	err := yaml.Unmarshal([]byte(`db:
  cluster:
    mssql:
      host: sql.example.test
    2:
      postgres:
        host: pg-b.example.test
        sync: false
    1:
      postgres:
        host: pg-a.example.test
`), &document)
	if err != nil {
		t.Fatalf("decode cluster members: %v", err)
	}
	got := document.DB.Cluster
	if len(got) != 3 || got[0].Key != "1.postgres" || got[1].Key != "2.postgres" || got[2].Key != "mssql" {
		t.Fatalf("cluster member order/keys = %#v", got)
	}
	if !got[0].Sync || got[1].Sync || !got[2].Sync {
		t.Fatalf("cluster sync defaults = %#v", got)
	}
	if got[0].Database.Type != "postgres" || got[0].Database.Host != "pg-a.example.test" {
		t.Fatalf("member connection = %#v", got[0].Database)
	}
}

func TestDatabaseClusterRejectsMixedNumbering(t *testing.T) {
	var document struct {
		DB DBSettings `yaml:"db"`
	}
	err := yaml.Unmarshal([]byte(`db:
  cluster:
    postgres:
      host: pg-a.example.test
    1:
      postgres:
        host: pg-b.example.test
`), &document)
	if err == nil || !strings.Contains(err.Error(), "must all be numbered") {
		t.Fatalf("mixed numbering error = %v", err)
	}
}
