package config

import (
	"fmt"
	"strings"
)

func splitDatabaseURLList(raw string) ([]string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}

	parts := make([]string, 0, 2)
	start := 0
	for index := 0; index < len(raw); index++ {
		if raw[index] != ',' || !startsDatabaseConnectionString(raw[index+1:]) {
			continue
		}
		parts = append(parts, strings.TrimSpace(raw[start:index]))
		start = index + 1
		for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n') {
			start++
		}
	}
	if len(parts) == 0 {
		return []string{raw}, false
	}
	parts = append(parts, strings.TrimSpace(raw[start:]))
	return parts, true
}

func startsDatabaseConnectionString(raw string) bool {
	value := strings.TrimLeft(raw, " \t\r\n")
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "server=") || strings.HasPrefix(lower, "data source=") || strings.HasPrefix(lower, "host=") {
		return true
	}
	colon := strings.IndexByte(value, ':')
	if colon < 1 || colon+2 >= len(value) || value[colon+1:colon+3] != "//" {
		return false
	}
	for index := 0; index < colon; index++ {
		character := value[index]
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || index > 0 && (character >= '0' && character <= '9' || character == '+' || character == '.' || character == '-')) {
			return false
		}
	}
	return true
}

func parseDatabaseURLList(raw string) (DBClusterSettings, bool, int) {
	parts, isList := splitDatabaseURLList(raw)
	if !isList {
		return nil, false, 0
	}
	members := make(DBClusterSettings, 0, len(parts))
	for index, connection := range parts {
		driver := databaseDriverForURL(connection)
		if driver != "postgres" && driver != "mysql" && driver != "mssql" && driver != "libsql" {
			return nil, true, index + 1
		}
		settings := DefaultConfig().DB.Database
		settings.Type = driver
		settings.URL = connection
		if nativeDriver, fields, native := parseNativeDatabaseString(connection); native {
			applyNativeDatabaseFields(&settings, nativeDriver, fields)
		}
		members = append(members, DatabaseClusterMember{
			Key:      fmt.Sprintf("%d.%s", index+1, driver),
			Type:     driver,
			Database: settings,
			TLS: DatabaseTLSSettings{
				Mode: settings.SSLMode,
				CA:   settings.SSLCA,
				Cert: settings.SSLCert,
				Key:  settings.SSLKey,
			},
			Sync: true,
		})
	}
	return members, true, 0
}

func publicDatabaseCluster(members DBClusterSettings) DBClusterSettings {
	public := append(DBClusterSettings(nil), members...)
	for index := range public {
		public[index].Database.Password = ""
		public[index].Database.Token = ""
		if databaseStringHasCredential(public[index].Database.URL) {
			public[index].Database.URL = ""
		}
	}
	return public
}
