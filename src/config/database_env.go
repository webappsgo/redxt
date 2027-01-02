package config

import (
	"os"
	"strings"
)

func expandDatabaseEnvironmentReferences(cfg *Config) {
	if cfg == nil {
		return
	}
	expand := func(value string) string {
		for {
			start := strings.Index(value, string([]byte{'$', '{'}))
			if start < 0 {
				return value
			}
			end := strings.IndexByte(value[start+2:], '}')
			if end < 0 {
				return value
			}
			end += start + 2
			name := value[start+2 : end]
			if name == "" || strings.ContainsAny(name, "{}$") {
				return value
			}
			replacement, _ := os.LookupEnv(name)
			value = value[:start] + replacement + value[end+1:]
		}
	}
	expandDatabase := func(database *Database) {
		database.URL = expand(database.URL)
		database.Host = expand(database.Host)
		database.Name = expand(database.Name)
		database.User = expand(database.User)
		database.Password = expand(database.Password)
		database.Token = expand(database.Token)
		database.SSLCA = expand(database.SSLCA)
		database.SSLCert = expand(database.SSLCert)
		database.SSLKey = expand(database.SSLKey)
	}
	expandDatabase(&cfg.Server.Database)
	cacheSettings := &cfg.Server.Cache
	cacheSettings.URL = expand(cacheSettings.URL)
	cacheSettings.Host = expand(cacheSettings.Host)
	cacheSettings.Username = expand(cacheSettings.Username)
	cacheSettings.Password = expand(cacheSettings.Password)
	cacheSettings.TLSCA = expand(cacheSettings.TLSCA)
	cacheSettings.TLSCert = expand(cacheSettings.TLSCert)
	cacheSettings.TLSKey = expand(cacheSettings.TLSKey)
	for index := range cfg.DB.Cluster {
		member := &cfg.DB.Cluster[index]
		expandDatabase(&member.Database)
		member.TLS.CA = expand(member.TLS.CA)
		member.TLS.Cert = expand(member.TLS.Cert)
		member.TLS.Key = expand(member.TLS.Key)
		member.Database.SSLMode = member.TLS.Mode
		member.Database.SSLCA = member.TLS.CA
		member.Database.SSLCert = member.TLS.Cert
		member.Database.SSLKey = member.TLS.Key
	}
}
