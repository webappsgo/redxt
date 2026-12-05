package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// fileEntry is one file this package writes into or reads out of a backup
// archive: a name relative to the archive root, plus its content.
type fileEntry struct {
	Name    string
	Data    []byte
	Mode    int64
	ModTime time.Time
}

// manifestName is the fixed path manifest.json occupies inside every
// archive this package writes.
const manifestName = "manifest.json"

// RestoreLimits bound an archive before and while it is extracted.
type RestoreLimits struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int
	MaxPathLength   int
}

// DefaultRestoreLimits are the PART 22 archive extraction defaults.
func DefaultRestoreLimits() RestoreLimits {
	return RestoreLimits{MaxArchiveSize: 20 << 30, MaxExpandedSize: 50 << 30, MaxFiles: 1000000, MaxPathLength: 4096}
}

func (l RestoreLimits) withDefaults() RestoreLimits {
	d := DefaultRestoreLimits()
	if l.MaxArchiveSize <= 0 {
		l.MaxArchiveSize = d.MaxArchiveSize
	}
	if l.MaxExpandedSize <= 0 {
		l.MaxExpandedSize = d.MaxExpandedSize
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = d.MaxFiles
	}
	if l.MaxPathLength <= 0 {
		l.MaxPathLength = d.MaxPathLength
	}
	return l
}

func archiveEntriesSize(entries []fileEntry) int64 {
	var total int64
	for _, entry := range entries {
		size := int64(len(entry.Data))
		if size > math.MaxInt64-total {
			return math.MaxInt64
		}
		total += size
	}
	return total
}

func enforceCombinedRestoreLimits(expandedSize int64, fileCount int, archiveSize int64, limits RestoreLimits) error {
	limits = limits.withDefaults()
	if archiveSize > limits.MaxArchiveSize {
		return fmt.Errorf("backup: combined archives exceed the %d byte archive limit", limits.MaxArchiveSize)
	}
	if expandedSize > limits.MaxExpandedSize {
		return fmt.Errorf("backup: combined archives exceed the %d byte expanded-size limit", limits.MaxExpandedSize)
	}
	if fileCount > limits.MaxFiles {
		return fmt.Errorf("backup: combined archives exceed the %d file limit", limits.MaxFiles)
	}
	return nil
}

// buildArchive tars and gzips entries plus manifest.json (built from
// manifestJSON) into a single in-memory ".tar.gz" payload. Nothing is
// written to disk here — the caller decides whether the returned bytes are
// the final file or get sealed by encryptArchive first, satisfying AI.md
// PART 22's "unencrypted archive never touches disk" requirement.
func buildArchive(entries []fileEntry, manifestJSON []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	all := make([]fileEntry, 0, len(entries)+1)
	all = append(all, entries...)
	all = append(all, fileEntry{Name: manifestName, Data: manifestJSON, Mode: 0o640})

	for _, e := range all {
		mode := e.Mode
		if mode == 0 {
			mode = 0o640
		}
		modTime := time.Time{}
		if !e.ModTime.IsZero() {
			modTime = time.Unix(e.ModTime.Unix(), 0).UTC()
		}
		hdr := &tar.Header{
			Name:    e.Name,
			Mode:    mode,
			Size:    int64(len(e.Data)),
			ModTime: modTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("backup: write tar header %s: %w", e.Name, err)
		}
		if _, err := tw.Write(e.Data); err != nil {
			return nil, fmt.Errorf("backup: write tar content %s: %w", e.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("backup: close tar writer: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("backup: close gzip writer: %w", err)
	}
	return buf.Bytes(), nil
}

// extractArchive extracts a ".tar.gz" payload (already gzip+tar, never
// encrypted — callers decrypt first) into destDir, which must already
// exist. It returns the manifest.json bytes separately from the other
// entries, since verification needs to parse it apart from the checksum
// computation.
func extractArchive(archive []byte, destDir string) (manifestJSON []byte, entries []fileEntry, err error) {
	return extractArchiveWithLimits(archive, destDir, DefaultRestoreLimits())
}

func extractArchiveWithLimits(archive []byte, destDir string, limits RestoreLimits) (manifestJSON []byte, entries []fileEntry, err error) {
	limits = limits.withDefaults()
	if int64(len(archive)) > limits.MaxArchiveSize {
		return nil, nil, fmt.Errorf("backup: archive exceeds the %d byte limit", limits.MaxArchiveSize)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, nil, fmt.Errorf("backup: open gzip reader: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	var expanded int64
	files := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("backup: read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, nil, fmt.Errorf("backup: unsupported archive entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
		files++
		if files > limits.MaxFiles {
			return nil, nil, fmt.Errorf("backup: archive exceeds the %d file limit", limits.MaxFiles)
		}
		if len(hdr.Name) > limits.MaxPathLength {
			return nil, nil, fmt.Errorf("backup: archive path exceeds the %d byte limit", limits.MaxPathLength)
		}
		cleaned, err := safeJoin(destDir, hdr.Name)
		if err != nil {
			return nil, nil, err
		}
		limit := limits.MaxExpandedSize - expanded
		data, err := readEntryLimit(tr, hdr.Name, limit)
		if err != nil {
			return nil, nil, err
		}
		size := int64(len(data))
		if size > limit {
			return nil, nil, fmt.Errorf("backup: archive exceeds the %d byte expanded-size limit", limits.MaxExpandedSize)
		}
		expanded += size
		if err := os.MkdirAll(filepath.Dir(cleaned), 0o750); err != nil {
			return nil, nil, fmt.Errorf("backup: create extract dir: %w", err)
		}
		if err := os.WriteFile(cleaned, data, 0o640); err != nil {
			return nil, nil, fmt.Errorf("backup: write extracted file %s: %w", hdr.Name, err)
		}
		if hdr.Name == manifestName {
			manifestJSON = data
			continue
		}
		entries = append(entries, fileEntry{Name: hdr.Name, Data: data, Mode: hdr.Mode, ModTime: hdr.ModTime})
	}
	return manifestJSON, entries, nil
}

func readEntryLimit(tr io.Reader, name string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, fmt.Errorf("backup: archive exceeds the configured extraction limit")
	}
	readLimit := maxBytes
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(tr, readLimit))
	if err != nil {
		return nil, fmt.Errorf("backup: read tar content %s: %w", name, err)
	}
	return data, nil
}

// safeJoin joins base and name, rejecting any name that would escape base
// via ".." or an absolute path — a defense against a crafted archive
// performing path traversal on extraction.
func safeJoin(base, name string) (string, error) {
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == ".." {
			return "", fmt.Errorf("backup: unsafe archive entry path %q", name)
		}
	}
	clean := filepath.Clean(filepath.FromSlash(name))
	volume := filepath.VolumeName(clean)
	driveLetter := len(name) >= 2 && ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) && name[1] == ':'
	if name == "" || strings.Contains(name, "\\") || driveLetter || filepath.IsAbs(name) || volume != "" || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("backup: unsafe archive entry path %q", name)
	}
	joined := filepath.Join(base, clean)
	rel, err := filepath.Rel(base, joined)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("backup: unsafe archive entry path %q", name)
	}
	return joined, nil
}

// contentChecksum hashes entries in a deterministic, name-sorted order so
// the same file set always yields the same checksum regardless of the
// order they were collected in. This is the value stored as manifest.json's
// "checksum" field and the value verification recomputes from the
// extracted archive to detect corruption or tampering.
func contentChecksum(entries []fileEntry) string {
	sorted := make([]fileEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	h := sha256.New()
	for _, e := range sorted {
		h.Write([]byte(e.Name))
		h.Write([]byte{0})
		h.Write(e.Data)
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// collectDir walks dir and returns one fileEntry per regular file found,
// with Name set to prefix + the path relative to dir (forward-slash
// separated, matching tar convention). It returns (nil, nil) if dir does
// not exist — the caller treats a missing optional directory as "not
// included" rather than an error, per AI.md PART 22's "if exists" columns.
func collectDir(dir, prefix string) ([]fileEntry, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: stat %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("backup: %s is not a directory", dir)
	}

	var entries []fileEntry
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		readPath := path
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			readPath, err = filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			relativeTarget, err := filepath.Rel(dir, readPath)
			if err != nil || relativeTarget == ".." || strings.HasPrefix(relativeTarget, ".."+string(os.PathSeparator)) || filepath.IsAbs(relativeTarget) {
				return fmt.Errorf("backup: refusing to follow symlink outside %s", dir)
			}
			info, err = os.Stat(readPath)
			if err != nil {
				return err
			}
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(readPath)
		if err != nil {
			return err
		}
		entries = append(entries, fileEntry{Name: prefix + filepath.ToSlash(rel), Data: data, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime()})
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("backup: collect %s: %w", dir, walkErr)
	}
	return entries, nil
}
