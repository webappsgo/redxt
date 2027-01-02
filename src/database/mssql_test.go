package database

import "testing"

func TestMSSQLPlaceholderQuery(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{
			name:  "positional placeholders",
			query: `SELECT * FROM srv_items WHERE id = ? AND name = ?`,
			want:  `SELECT * FROM srv_items WHERE id = @p1 AND name = @p2`,
		},
		{
			name:  "quoted and commented question marks",
			query: `SELECT '?' AS literal, [a?b] FROM srv_items WHERE id = ? -- ?`,
			want:  `SELECT '?' AS literal, [a?b] FROM srv_items WHERE id = @p1 -- ?`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mssqlPlaceholderQuery(tt.query); got != tt.want {
				t.Errorf("mssqlPlaceholderQuery() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMSSQLInsertReturningQuery(t *testing.T) {
	got, err := mssqlInsertReturningQuery(`INSERT INTO users (username, email) VALUES (?, ?)`)
	if err != nil {
		t.Fatalf("mssqlInsertReturningQuery(): %v", err)
	}
	want := `INSERT INTO usr_users (username, email) OUTPUT INSERTED.id VALUES (?, ?)`
	if got != want {
		t.Errorf("mssqlInsertReturningQuery() = %q, want %q", got, want)
	}
}

func TestMSSQLInsertReturningQueryRejectsUnsupportedShape(t *testing.T) {
	if _, err := mssqlInsertReturningQuery(`INSERT INTO users DEFAULT VALUES`); err == nil {
		t.Fatal("mssqlInsertReturningQuery() accepted an insert without a VALUES list")
	}
}
