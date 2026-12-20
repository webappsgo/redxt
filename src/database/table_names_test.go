package database

import "testing"

func TestTableNameUsesSQLiteAndRemoteLayouts(t *testing.T) {
	tests := []struct {
		name  string
		db    *DB
		table string
		want  string
	}{
		{name: "SQLite server table", db: &DB{driver: DriverSQLite, name: "server"}, table: "audit_log", want: "audit_log"},
		{name: "SQLite user table", db: &DB{driver: DriverSQLite, name: "users"}, table: "admins", want: "admins"},
		{name: "PostgreSQL server table", db: &DB{driver: DriverPostgres, name: "server"}, table: "audit_log", want: "srv_audit_log"},
		{name: "PostgreSQL user table", db: &DB{driver: DriverPostgres, name: "users"}, table: "admins", want: "usr_admins"},
		{name: "PostgreSQL org dataset table", db: &DB{driver: DriverPostgres, name: "users"}, table: "org_data_zones", want: "usr_org_data_zones"},
		{name: "PostgreSQL org dataset record table", db: &DB{driver: DriverPostgres, name: "users"}, table: "org_dataset_records", want: "usr_org_dataset_records"},
		{name: "PostgreSQL DHCP scope table", db: &DB{driver: DriverPostgres, name: "users"}, table: "org_dhcp_scopes", want: "usr_org_dhcp_scopes"},
		{name: "explicit shared table", db: &DB{driver: DriverPostgres, name: "server"}, table: "srv_cluster_state", want: "srv_cluster_state"},
		{name: "unregistered table", db: &DB{driver: DriverPostgres, name: "server"}, table: "information_schema", want: "information_schema"},
		{name: "libSQL server table", db: &DB{driver: DriverLibSQL, name: "server"}, table: "audit_log", want: "srv_audit_log"},
		{name: "libSQL user table", db: &DB{driver: DriverLibSQL, name: "users"}, table: "admins", want: "usr_admins"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := TableName(tt.db, tt.table); got != tt.want {
				t.Errorf("TableName(%q) = %q, want %q", tt.table, got, tt.want)
			}
		})
	}
}

func TestRewritePostgresTableNames(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{
			name:  "schema and foreign key",
			query: "CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id))",
			want:  "CREATE TABLE IF NOT EXISTS usr_admins (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES usr_users(id))",
		},
		{
			name:  "query and index",
			query: "SELECT id FROM admins a JOIN admin_sessions s ON s.admin_id = a.id; CREATE INDEX IF NOT EXISTS idx_sessions ON admin_sessions(expires_at)",
			want:  "SELECT id FROM usr_admins a JOIN srv_admin_sessions s ON s.admin_id = a.id; CREATE INDEX IF NOT EXISTS idx_sessions ON srv_admin_sessions(expires_at)",
		},
		{
			name:  "alias matching logical table name",
			query: "SELECT admins.id FROM admins admins",
			want:  "SELECT admins.id FROM usr_admins admins",
		},
		{
			name:  "updates and deletes",
			query: "UPDATE audit_log SET action = ? WHERE id = ?; DELETE FROM users WHERE id = ?",
			want:  "UPDATE srv_audit_log SET action = ? WHERE id = ?; DELETE FROM usr_users WHERE id = ?",
		},
		{
			name:  "literal and comments stay untouched",
			query: "SELECT 'FROM users' AS example FROM users -- FROM admins\n/* JOIN admins */",
			want:  "SELECT 'FROM users' AS example FROM usr_users -- FROM admins\n/* JOIN admins */",
		},
		{
			name:  "qualified and unknown names stay untouched",
			query: "SELECT * FROM information_schema.tables JOIN public.users u ON true",
			want:  "SELECT * FROM information_schema.tables JOIN public.users u ON true",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rewriteSharedTableNames(tt.query); got != tt.want {
				t.Errorf("rewriteSharedTableNames() = %q, want %q", got, tt.want)
			}
		})
	}
}
