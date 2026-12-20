package startup

import (
	"context"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/urlvars"
)

type learnedOriginObservation struct {
	host   string
	scheme string
}

func (s *Server) restoreTrustedProxyScheme(ctx context.Context) string {
	if s.ServerDB == nil {
		return ""
	}
	scheme, err := database.ReadTrustedProxyScheme(ctx, s.ServerDB)
	if err != nil {
		if s.Log != nil {
			s.Log.Warnf("Could not restore the trusted-proxy URL scheme: %v", err)
		}
		return ""
	}
	return scheme
}

func (s *Server) startLearnedOriginPersistence(parent context.Context) {
	if s.ServerDB == nil {
		return
	}
	s.learnedOriginUpdates = make(chan learnedOriginObservation, 1024)
	ctx, cancel := context.WithCancel(parent)
	s.learnedOriginCancel = cancel
	s.learnedOriginWG.Add(1)
	go func() {
		defer s.learnedOriginWG.Done()
		persist := func(origin learnedOriginObservation) {
			writeCtx, writeCancel := context.WithTimeout(context.Background(), database.TimeoutWrite)
			defer writeCancel()
			if err := database.WriteLearnedOrigin(writeCtx, s.ServerDB, origin.host, origin.scheme, time.Now().UTC()); err != nil && s.Log != nil {
				s.Log.Warnf("Could not persist trusted-proxy origin: %v", err)
			}
		}
		for {
			select {
			case <-ctx.Done():
				for {
					select {
					case origin := <-s.learnedOriginUpdates:
						persist(origin)
					default:
						return
					}
				}
			case origin := <-s.learnedOriginUpdates:
				persist(origin)
			}
		}
	}()
}

func (s *Server) queueLearnedOrigin(host, scheme string) {
	updates := s.learnedOriginUpdates
	if updates == nil {
		return
	}
	select {
	case updates <- learnedOriginObservation{host: host, scheme: scheme}:
	default:
		if s.Log != nil {
			s.Log.Warnf("Could not queue trusted-proxy origin persistence: queue is full")
		}
	}
}

func (s *Server) refreshTrustedProxyScheme(ctx context.Context) {
	if s.ServerDB == nil || s.URLVars == nil {
		return
	}
	scheme, err := database.ReadTrustedProxyScheme(ctx, s.ServerDB)
	if err != nil {
		if s.Log != nil {
			s.Log.Warnf("Could not refresh the trusted-proxy URL scheme: %v", err)
		}
		return
	}
	if scheme != "" {
		s.URLVars.SetLearnedProxyScheme(scheme)
	}
	origins, err := database.ReadLearnedOriginEntries(ctx, s.ServerDB, time.Now().UTC())
	if err != nil {
		if s.Log != nil {
			s.Log.Warnf("Could not refresh trusted-proxy origins: %v", err)
		}
		return
	}
	urlOrigins := make([]urlvars.LearnedOrigin, 0, len(origins))
	for _, origin := range origins {
		urlOrigins = append(urlOrigins, urlvars.LearnedOrigin{Host: origin.Host, Scheme: origin.Scheme})
	}
	s.URLVars.SetLearnedOrigins(urlOrigins)
}
