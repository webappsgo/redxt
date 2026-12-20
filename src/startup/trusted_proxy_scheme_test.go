package startup

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestTrustedProxySchemePersistsAcrossResolverRestart(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}

	server := &Server{ServerDB: db}
	workerCtx, cancel := context.WithCancel(ctx)
	server.startLearnedOriginPersistence(workerCtx)
	options := urlvars.Options{
		Domain: "example.com", SkipPublicIPDetection: true,
		OnTrustedOrigin: server.queueLearnedOrigin,
	}
	resolver := urlvars.New(options)
	request := httptest.NewRequest("GET", "http://internal/", nil)
	request.RemoteAddr = "10.0.0.5:42000"
	request.Header.Set(urlvars.HeaderForwardedProto, "https")
	request.Header.Set(urlvars.HeaderForwardedHost, "edge.example.com")
	if scheme, _, _ := resolver.URLVars(request); scheme != "https" {
		t.Fatalf("request scheme = %q, want https", scheme)
	}

	deadline := time.Now().Add(2 * time.Second)
	var learned string
	for time.Now().Before(deadline) {
		learned, err = database.ReadTrustedProxyScheme(ctx, db)
		if err != nil {
			t.Fatalf("ReadTrustedProxyScheme: %v", err)
		}
		if learned == "https" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	server.learnedOriginWG.Wait()
	if learned != "https" {
		t.Fatalf("persisted trusted proxy scheme = %q, want https", learned)
	}
	clusterNode := urlvars.New(urlvars.Options{
		Domain: "example.com", SkipPublicIPDetection: true, LearnedProxyScheme: "http",
	})
	server.URLVars = clusterNode
	server.refreshTrustedProxyScheme(ctx)
	if scheme, _, _ := clusterNode.URLVars(nil); scheme != "https" {
		t.Fatalf("no-request scheme after cluster refresh = %q, want https", scheme)
	}
	if hosts := clusterNode.LearnedHosts(); len(hosts) != 1 || hosts[0] != "edge.example.com" {
		t.Fatalf("learned hosts after cluster refresh = %v", hosts)
	}

	restarted := urlvars.New(urlvars.Options{
		Domain: "example.com", SkipPublicIPDetection: true, LearnedProxyScheme: learned,
	})
	learnedOrigins, err := database.ReadLearnedOriginEntries(ctx, db, time.Now().UTC())
	if err != nil {
		t.Fatalf("ReadLearnedOriginEntries: %v", err)
	}
	urlOrigins := make([]urlvars.LearnedOrigin, 0, len(learnedOrigins))
	for _, origin := range learnedOrigins {
		urlOrigins = append(urlOrigins, urlvars.LearnedOrigin{Host: origin.Host, Scheme: origin.Scheme})
	}
	restarted.SetLearnedOrigins(urlOrigins)
	if scheme, _, _ := restarted.URLVars(nil); scheme != "https" {
		t.Fatalf("no-request scheme after resolver restart = %q, want https", scheme)
	}
	if hosts := restarted.LearnedHosts(); len(hosts) != 1 || hosts[0] != "edge.example.com" {
		t.Fatalf("learned hosts after restart = %v", hosts)
	}
	if !restarted.IsOwnOrigin("https://edge.example.com", nil) {
		t.Fatal("restart did not restore the learned origin scheme")
	}
}
