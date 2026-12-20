package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
)

var releaseVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$`)

var releasePlatforms = []struct {
	os   string
	arch string
	ext  string
}{
	{os: "linux", arch: "amd64"},
	{os: "linux", arch: "arm64"},
	{os: "darwin", arch: "amd64"},
	{os: "darwin", arch: "arm64"},
	{os: "windows", arch: "amd64", ext: ".exe"},
	{os: "windows", arch: "arm64", ext: ".exe"},
	{os: "freebsd", arch: "amd64"},
	{os: "freebsd", arch: "arm64"},
}

// cliBinaryDir resolves the release directory configured by PART 33.
// An unset value uses the required {data_dir}/cli location.
func cliBinaryDir(o Options) string {
	if o.Paths.Data == "" {
		return ""
	}
	dir := strings.TrimSpace(o.Config.CLI.BinaryDownload.Dir)
	if dir == "" {
		return filepath.Join(o.Paths.Data, "cli")
	}
	dir = strings.ReplaceAll(dir, "{data_dir}", o.Paths.Data)
	if !filepath.IsAbs(dir) {
		return ""
	}
	return filepath.Clean(dir)
}

// agentBinaryDir resolves the operator-provisioned agent release bundle
// required by PART 33.
func agentBinaryDir(o Options) string {
	if o.Paths.Data == "" {
		return ""
	}
	return filepath.Join(o.Paths.Data, "agent")
}

// releaseAssets reads the operator-provisioned version metadata and
// publishes only regular binary files whose bytes match sha256.txt.
// Scanning on each discovery request makes directory changes visible
// immediately without a second watcher lifecycle.
func releaseAssets(dir, binaryKind string) map[string]BinaryVersion {
	assets := make(map[string]BinaryVersion)
	if dir == "" || (binaryKind != "cli" && binaryKind != "agent") {
		return assets
	}
	versionData, err := readRegularFile(filepath.Join(dir, "version.txt"), 128)
	if err != nil {
		return assets
	}
	version := strings.TrimSpace(string(versionData))
	if !releaseVersionPattern.MatchString(version) {
		return assets
	}
	checksumData, err := readRegularFile(filepath.Join(dir, "sha256.txt"), 1<<20)
	if err != nil {
		return assets
	}
	checksums := parseReleaseChecksums(string(checksumData))
	project := paths.ProjectName()
	for _, platform := range releasePlatforms {
		name := fmt.Sprintf("%s-%s-%s-%s%s", project, binaryKind, platform.os, platform.arch, platform.ext)
		expected := checksums[name]
		if len(expected) != sha256.Size*2 {
			continue
		}
		file, _, actual, err := openVerifiedReleaseBinary(dir, name, expected)
		if err != nil {
			slog.Warn("release binary is unavailable or has a checksum mismatch; not publishing", "file", name, "error", err)
			continue
		}
		_ = file.Close()
		assets[platform.os+"-"+platform.arch] = BinaryVersion{Version: version, SHA256: actual}
	}
	return assets
}

func parseReleaseChecksums(contents string) map[string]string {
	checksums := make(map[string]string)
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) != name || name == "." || name == ".." {
			continue
		}
		checksums[name] = strings.ToLower(fields[0])
	}
	return checksums
}

func readRegularFile(name string, limit int64) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("not a regular file within the size limit")
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, limit+1))
}

// NewCLIBinaryHandler streams one verified, operator-provisioned CLI
// release asset. Authentication is enforced only when the operator
// enabled cli.binary_download.require_auth.
func NewCLIBinaryHandler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.Config.CLI.BinaryDownload.RequireAuth && !validBinaryBearer(o, r, "") {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		dir := cliBinaryDir(o)
		filename := r.PathValue("filename")
		if serveReleaseBinary(w, r, dir, "cli", o.Config.CLI.BinaryDownload.RequireAuth) && o.BinaryDownloadAudit != nil {
			if osArch, ok := releaseOSArch(filename, "cli"); ok {
				ip := r.RemoteAddr
				if o.ClientIP != nil {
					ip = o.ClientIP(r)
				}
				asset := releaseAssets(dir, "cli")[osArch]
				o.BinaryDownloadAudit("cli.update_started", map[string]any{"os_arch": osArch, "version": asset.Version, "ip": ip})
			}
		}
	})
}

// NewAgentBinaryHandler streams agent releases using an agent-scoped
// Bearer token from the operator-provisioned agent release bundle.
func NewAgentBinaryHandler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validBinaryBearer(o, r, "agent") {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		serveReleaseBinary(w, r, agentBinaryDir(o), "agent", true)
	})
}

// NewUserAgentBinaryHandler limits the user-scoped update route to user-owned
// agent credentials before applying the shared binary verification flow.
func NewUserAgentBinaryHandler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		info, err := security.ParseToken(parts[1])
		if err != nil || info.OwnerType != security.OwnerUser || !validBinaryBearer(o, r, "agent") {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		serveReleaseBinary(w, r, agentBinaryDir(o), "agent", true)
	})
}

// NewOrgAgentBinaryHandler requires an agent-scoped token owned by the
// organization named in the scoped route before serving the verified release.
func NewOrgAgentBinaryHandler(o Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		info, err := security.ParseToken(parts[1])
		if err != nil || info.OwnerType != security.OwnerOrg || o.VerifyOrgAgentBinaryToken == nil || !o.VerifyOrgAgentBinaryToken(r.Context(), parts[1], r.PathValue("slug")) {
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
			return
		}
		serveReleaseBinary(w, r, agentBinaryDir(o), "agent", true)
	})
}

func validBinaryBearer(o Options, r *http.Request, requiredScope string) bool {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || o.VerifyBinaryToken == nil {
		return false
	}
	return o.VerifyBinaryToken(r.Context(), parts[1], requiredScope)
}

func serveReleaseBinary(w http.ResponseWriter, r *http.Request, dir, binaryKind string, private bool) bool {
	filename := r.PathValue("filename")
	if dir == "" || !validReleaseFilename(filename, binaryKind) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return false
	}
	versionData, err := readRegularFile(filepath.Join(dir, "version.txt"), 128)
	if err != nil || !releaseVersionPattern.MatchString(strings.TrimSpace(string(versionData))) {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return false
	}
	checksums, err := readRegularFile(filepath.Join(dir, "sha256.txt"), 1<<20)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return false
	}
	expected := parseReleaseChecksums(string(checksums))[filename]
	file, size, actual, err := openVerifiedReleaseBinary(dir, filename, expected)
	if err != nil {
		_ = apierror.SendErrorCode(w, apierror.CodeNotFound)
		return false
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if private {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	w.Header().Set("ETag", `"`+actual+`"`)
	w.Header().Set("Content-Length", fmt.Sprint(size))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, file)
	}
	return true
}

func validReleaseFilename(filename, binaryKind string) bool {
	_, ok := releaseOSArch(filename, binaryKind)
	return ok
}

func releaseOSArch(filename, binaryKind string) (string, bool) {
	for _, platform := range releasePlatforms {
		if filename == fmt.Sprintf("%s-%s-%s-%s%s", paths.ProjectName(), binaryKind, platform.os, platform.arch, platform.ext) {
			return platform.os + "-" + platform.arch, true
		}
	}
	return "", false
}

func openVerifiedReleaseBinary(dir, filename, expected string) (*os.File, int64, string, error) {
	if len(expected) != sha256.Size*2 {
		return nil, 0, "", fmt.Errorf("missing release checksum")
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return nil, 0, "", err
	}
	path := filepath.Join(dir, filename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, 0, "", fmt.Errorf("release binary is unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, "", err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Size() != info.Size() {
		_ = file.Close()
		return nil, 0, "", fmt.Errorf("release binary changed while opening")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		_ = file.Close()
		return nil, 0, "", err
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		_ = file.Close()
		return nil, 0, "", fmt.Errorf("release binary checksum mismatch")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, 0, "", err
	}
	return file, opened.Size(), actual, nil
}
