package cve

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	remotetransport "github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/retry"
)

const trivyLayerMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"

// TrivyUpdater downloads the published Trivy database OCI artifact.
type TrivyUpdater struct {
	Source string
	Dir    string
}

type trivyMetadata struct {
	NextUpdate time.Time `json:"NextUpdate"`
}

// Update skips a current database, otherwise extracts and validates the OCI
// layer before swapping the complete directory into place.
func (u *TrivyUpdater) Update(ctx context.Context) error {
	if u.Dir == "" {
		return errors.New("trivy data directory is empty")
	}
	if !trivyNeedsUpdate(u.Dir, time.Now().UTC()) {
		return nil
	}
	source := strings.TrimSpace(u.Source)
	if source == "" {
		source = "ghcr.io/aquasecurity/trivy-db:2"
	}
	ref, err := name.ParseReference(source)
	if err != nil {
		return fmt.Errorf("parse Trivy OCI reference: %w", err)
	}
	image, err := pullTrivyImage(ctx, ref)
	if err != nil {
		return fmt.Errorf("pull Trivy OCI image: %w", err)
	}
	layers, err := image.Layers()
	if err != nil {
		return fmt.Errorf("read Trivy OCI layers: %w", err)
	}
	var selected io.ReadCloser
	for _, layer := range layers {
		mediaType, err := layer.MediaType()
		if err != nil {
			return fmt.Errorf("read Trivy layer media type: %w", err)
		}
		if mediaType == types.MediaType(trivyLayerMediaType) {
			if selected != nil {
				return errors.New("trivy image contains multiple database layers")
			}
			selected, err = layer.Compressed()
			if err != nil {
				return fmt.Errorf("read Trivy database layer: %w", err)
			}
		}
	}
	if selected == nil {
		return errors.New("trivy image has no vulnerability database layer")
	}
	if err := u.installLayer(selected); err != nil {
		return errors.Join(err, selected.Close())
	}
	return selected.Close()
}

type trivyAttemptTransport struct {
	inner http.RoundTripper
	mu    sync.Mutex
	last  *retry.HTTPStatusError
}

func (t *trivyAttemptTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	copy := request.Clone(request.Context())
	if copy.Header.Get("User-Agent") == "" {
		copy.Header.Set("User-Agent", version.UserAgent())
	}
	response, err := t.inner.RoundTrip(copy)
	var statusErr *retry.HTTPStatusError
	if response != nil {
		candidate := retry.HTTPError(response)
		switch candidate.Status {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			statusErr = candidate
		}
	}
	t.mu.Lock()
	t.last = statusErr
	t.mu.Unlock()
	return response, err
}

func (t *trivyAttemptTransport) reset() {
	t.mu.Lock()
	t.last = nil
	t.mu.Unlock()
}

func (t *trivyAttemptTransport) retryError() *retry.HTTPStatusError {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last
}

func pullTrivyImage(ctx context.Context, ref name.Reference) (v1.Image, error) {
	registryAuth, err := authn.DefaultKeychain.Resolve(ref.Context().Registry)
	if err != nil {
		return nil, fmt.Errorf("resolve Trivy registry credentials: %w", err)
	}
	attempt := &trivyAttemptTransport{inner: remote.DefaultTransport}
	var image v1.Image
	err = retry.DoWithPolicy(ctx, retry.DefaultPolicy(), func() error {
		attempt.reset()
		registryTransport, transportErr := remotetransport.NewWithContext(ctx, ref.Context().Registry, registryAuth, attempt, []string{ref.Context().Scope(remotetransport.PullScope)})
		if transportErr != nil {
			if statusErr := attempt.retryError(); statusErr != nil {
				return errors.Join(transportErr, statusErr)
			}
			return transportErr
		}
		image, err = remote.Image(ref, remote.WithContext(ctx), remote.WithTransport(registryTransport))
		if err != nil {
			if statusErr := attempt.retryError(); statusErr != nil {
				return errors.Join(err, statusErr)
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return image, nil
}

func trivyNeedsUpdate(dir string, now time.Time) bool {
	db, err := os.Stat(filepath.Join(dir, "trivy.db"))
	if err != nil || !db.Mode().IsRegular() || db.Size() == 0 {
		return true
	}
	metadata, err := readTrivyMetadata(filepath.Join(dir, "metadata.json"))
	return err != nil || !metadata.NextUpdate.After(now.UTC())
}

// HealthStatus reports error when no valid DB is installed and degraded when
// its successful installation marker is older than 72 hours.
func (u *TrivyUpdater) HealthStatus(now time.Time) string {
	db, err := os.Stat(filepath.Join(u.Dir, "trivy.db"))
	if err != nil || !db.Mode().IsRegular() || db.Size() == 0 {
		return "error"
	}
	if _, err := readTrivyMetadata(filepath.Join(u.Dir, "metadata.json")); err != nil {
		return "error"
	}
	updated, err := readMarker(filepath.Join(filepath.Dir(u.Dir), "trivy.last_updated"))
	if err != nil || now.UTC().Sub(updated) > 72*time.Hour {
		return "degraded"
	}
	return "ok"
}

func (u *TrivyUpdater) installLayer(reader io.Reader) error {
	parent := filepath.Dir(u.Dir)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return err
	}
	tempDir, err := os.MkdirTemp(parent, ".trivy-update-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	compressed, err := gzip.NewReader(reader)
	if err != nil {
		return fmt.Errorf("open Trivy database archive: %w", err)
	}
	archive := tar.NewReader(compressed)
	seen := map[string]bool{}
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = compressed.Close()
			return fmt.Errorf("read Trivy database archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if header.Name != "trivy.db" && header.Name != "metadata.json" {
			continue
		}
		if seen[header.Name] || header.Size <= 0 || header.Size > 2<<30 {
			_ = compressed.Close()
			return fmt.Errorf("invalid Trivy archive entry %q", header.Name)
		}
		seen[header.Name] = true
		file, err := os.OpenFile(filepath.Join(tempDir, header.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
		if err != nil {
			_ = compressed.Close()
			return err
		}
		written, copyErr := io.CopyN(file, archive, header.Size)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || written != header.Size {
			_ = compressed.Close()
			return fmt.Errorf("extract Trivy archive entry %q: %w", header.Name, errors.Join(copyErr, closeErr))
		}
	}
	if _, err := io.Copy(io.Discard, compressed); err != nil {
		_ = compressed.Close()
		return fmt.Errorf("validate Trivy database archive: %w", err)
	}
	if err := compressed.Close(); err != nil {
		return fmt.Errorf("close Trivy database archive: %w", err)
	}
	if !seen["trivy.db"] || !seen["metadata.json"] {
		return errors.New("trivy archive is missing trivy.db or metadata.json")
	}
	metadata, err := readTrivyMetadata(filepath.Join(tempDir, "metadata.json"))
	if err != nil {
		return fmt.Errorf("validate Trivy metadata: %w", err)
	}
	_ = metadata
	marker := filepath.Join(parent, "trivy.last_updated")
	stamp := []byte(time.Now().UTC().Format(time.RFC3339) + "\n")
	return replaceDirectory(tempDir, u.Dir, marker, stamp)
}

func readTrivyMetadata(path string) (trivyMetadata, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return trivyMetadata{}, err
	}
	var metadata trivyMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return trivyMetadata{}, err
	}
	if metadata.NextUpdate.IsZero() {
		return trivyMetadata{}, errors.New("trivy metadata has no NextUpdate")
	}
	return metadata, nil
}

func replaceDirectory(tempDir, target, marker string, stamp []byte) error {
	old, err := os.MkdirTemp(filepath.Dir(target), ".trivy-previous-*")
	if err != nil {
		return err
	}
	if err := os.Remove(old); err != nil {
		return err
	}
	hadTarget := false
	if _, err := os.Lstat(target); err == nil {
		hadTarget = true
		if err := os.Rename(target, old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tempDir, target); err != nil {
		if hadTarget {
			if restoreErr := os.Rename(old, target); restoreErr != nil {
				return errors.Join(err, fmt.Errorf("restore previous Trivy database: %w", restoreErr))
			}
		}
		return err
	}
	if err := atomicWrite(marker, stamp, 0o640); err != nil {
		removeErr := os.RemoveAll(target)
		var restoreErr error
		if hadTarget {
			restoreErr = os.Rename(old, target)
		}
		return errors.Join(err, removeErr, restoreErr)
	}
	if hadTarget {
		if err := os.RemoveAll(old); err != nil {
			return fmt.Errorf("remove previous Trivy database: %w", err)
		}
	}
	return nil
}
