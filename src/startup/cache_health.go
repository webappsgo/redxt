package startup

import (
	"bytes"
	"context"
	"path/filepath"
	"time"

	"github.com/webappsgo/redxt/src/cache"
)

const healthCacheProbeKey = "healthz:probe"

func (s *Server) initHealthCache() {
	cfg := s.Config.Server.Cache
	typeName := cfg.Type
	if typeName == cache.TypeNone {
		typeName = cache.TypeMemory
	}
	client, err := cache.New(cache.Config{
		Type:          typeName,
		URL:           cfg.URL,
		Host:          cfg.Host,
		Port:          cfg.Port,
		Username:      cfg.Username,
		Password:      cfg.Password,
		DB:            cfg.DB,
		TLS:           cfg.TLS,
		TLSSkipVerify: cfg.TLSSkipVerify,
		TLSCA:         cacheTLSPath(s.Paths.Config, cfg.TLSCA),
		TLSCert:       cacheTLSPath(s.Paths.Config, cfg.TLSCert),
		TLSKey:        cacheTLSPath(s.Paths.Config, cfg.TLSKey),
		PoolSize:      cfg.PoolSize,
		MinIdle:       cfg.MinIdle,
		Timeout:       cfg.Timeout.Duration(),
		Prefix:        cfg.Prefix,
		TTL:           cfg.TTL.Duration(),
		Cluster:       cfg.Cluster,
		ClusterNodes:  cfg.ClusterNodes,
	})
	if err != nil {
		s.healthCacheUnavailable.Store(true)
		s.Log.Warnf("Cache backend unavailable; health checks will report it: %v", err)
		return
	}
	s.healthCache = client
}

func cacheTLSPath(configDir, name string) string {
	if name == "" {
		return ""
	}
	return filepath.Join(configDir, "ssl", name)
}

func (s *Server) probeHealthCache(parent context.Context) bool {
	if s.healthCache == nil {
		s.healthCacheUnavailable.Store(true)
		return false
	}
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	ctx = cache.WithoutUsageStats(ctx)
	want := []byte("redxt-health-probe")
	setErr := s.healthCache.Set(ctx, healthCacheProbeKey, want, time.Second)
	got, found, getErr := s.healthCache.Get(ctx, healthCacheProbeKey)
	deleteErr := s.healthCache.Delete(ctx, healthCacheProbeKey)
	if setErr != nil || getErr != nil || deleteErr != nil || !found || !bytes.Equal(got, want) {
		s.healthCacheUnavailable.Store(true)
		return false
	}
	s.healthCacheUnavailable.Store(false)
	return true
}
