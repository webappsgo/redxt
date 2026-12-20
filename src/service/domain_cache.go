package service

import (
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

const (
	domainResolutionCacheTTL   = 30 * time.Second
	maxDomainResolutionEntries = 1024
)

type domainResolutionEntry struct {
	domain    model.Domain
	expiresAt time.Time
}

func (s *Service) cachedDomain(host string, now time.Time) (model.Domain, bool) {
	s.domainCacheMu.Lock()
	defer s.domainCacheMu.Unlock()
	entry, ok := s.domainCache[host]
	if !ok {
		return model.Domain{}, false
	}
	if !now.Before(entry.expiresAt) {
		delete(s.domainCache, host)
		return model.Domain{}, false
	}
	return entry.domain, true
}

func (s *Service) cacheDomain(host string, domain model.Domain, now time.Time) {
	s.domainCacheMu.Lock()
	defer s.domainCacheMu.Unlock()
	if len(s.domainCache) >= maxDomainResolutionEntries {
		for key, entry := range s.domainCache {
			if !now.Before(entry.expiresAt) {
				delete(s.domainCache, key)
			}
		}
		if len(s.domainCache) >= maxDomainResolutionEntries {
			clear(s.domainCache)
		}
	}
	s.domainCache[host] = domainResolutionEntry{domain: domain, expiresAt: now.Add(domainResolutionCacheTTL)}
}

func (s *Service) invalidateDomainResolutionCache(name string) {
	s.domainCacheMu.Lock()
	defer s.domainCacheMu.Unlock()
	name = canonicalDomainHost(name)
	delete(s.domainCache, name)
	for host, entry := range s.domainCache {
		if strings.EqualFold(entry.domain.Name, name) {
			delete(s.domainCache, host)
		}
	}
}
