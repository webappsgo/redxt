package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

// Manifest is the exact manifest.json shape from AI.md PART 22.
type Manifest struct {
	Type             string         `json:"type"`
	SnapshotAt       time.Time      `json:"snapshot_at"`
	SHA256           string         `json:"sha256"`
	Files            []ManifestFile `json:"files"`
	BaseBackup       string         `json:"base_backup,omitempty"`
	BaseSHA256       string         `json:"base_sha256,omitempty"`
	Deleted          []string       `json:"deleted,omitempty"`
	Version          string         `json:"version"`
	CreatedAt        time.Time      `json:"created_at"`
	CreatedBy        string         `json:"created_by"`
	AppVersion       string         `json:"app_version"`
	SourceDriver     string         `json:"source_driver"`
	Contents         []string       `json:"contents"`
	Encrypted        bool           `json:"encrypted"`
	EncryptionMethod string         `json:"encryption_method,omitempty"`
	Checksum         string         `json:"checksum"`
}

// ManifestFile records a snapshot file's size, modification time, and digest.
type ManifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

// CollectOptions selects which optional content groups AI.md PART 22's
// "Backup Contents" table marks as flag-gated.
type CollectOptions struct {
	IncludeSSL   bool
	IncludeData  bool
	AppSecretsDB appSecretQueryer
}

// collectEntries reads every file the AI.md PART 22 "Backup Contents" table
// lists into memory: server.yml and the local databases, optional config
// areas, template/theme, and flag-gated SSL/data. It returns the
// entries to archive plus the top-level "contents" summary manifest.json
// records (directory groups collapsed to one "name/" entry, matching the
// spec's example).
func collectEntries(p paths.Paths, opts CollectOptions) (entries []fileEntry, contents []string, err error) {
	serverDBPath := dbPath(p, database.ServerDBFile)
	serverDB, appSecrets, serverDBExists, err := snapshotServerSQLite(serverDBPath)
	if err != nil {
		return nil, nil, err
	}
	if opts.AppSecretsDB != nil {
		appSecrets, err = exportAppSecrets(context.Background(), opts.AppSecretsDB)
		if err != nil {
			return nil, nil, err
		}
	}
	usersDBPath := dbPath(p, database.UsersDBFile)
	usersDB, usersDBExists, err := snapshotSQLiteIfPresent(usersDBPath)
	if err != nil {
		return nil, nil, err
	}

	cfgBytes, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: read %s: %w", p.ConfigFile, err)
	}
	var savedConfig config.Config
	if err := yaml.Unmarshal(cfgBytes, &savedConfig); err != nil {
		return nil, nil, fmt.Errorf("backup: parse %s: %w", p.ConfigFile, err)
	}
	cfgBytes, err = blankOperatorToken(cfgBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: sanitize server.yml: %w", err)
	}
	entries = append(entries, fileEntry{Name: "server.yml", Data: cfgBytes, Mode: 0o600, ModTime: fileModTime(p.ConfigFile)})
	contents = append(contents, "server.yml")
	connectionTLS := []string{
		savedConfig.Server.Database.SSLCA, savedConfig.Server.Database.SSLCert, savedConfig.Server.Database.SSLKey,
		savedConfig.Server.Cache.TLSCA, savedConfig.Server.Cache.TLSCert, savedConfig.Server.Cache.TLSKey,
		savedConfig.Logs.Syslog.TLSCAFile, savedConfig.Logs.Syslog.TLSClientCert, savedConfig.Logs.Syslog.TLSClientKey,
	}
	seenTLS := make(map[string]struct{})
	for _, name := range connectionTLS {
		if name == "" {
			continue
		}
		path := name
		if !filepath.IsAbs(path) {
			path = filepath.Join(p.SSL, path)
		}
		entry, err := collectReferencedFile(p.SSL, path, "ssl/")
		if err != nil {
			return nil, nil, fmt.Errorf("backup: collect referenced connection TLS file %q: %w", name, err)
		}
		if _, exists := seenTLS[entry.Name]; !exists {
			entries = append(entries, entry)
			seenTLS[entry.Name] = struct{}{}
		}
	}
	if len(seenTLS) > 0 {
		contents = append(contents, "ssl/referenced-connection-tls")
	}
	if serverDBExists {
		entries = append(entries, fileEntry{Name: database.ServerDBFile, Data: serverDB, Mode: 0o640, ModTime: fileModTime(serverDBPath)})
		contents = append(contents, database.ServerDBFile)
	}
	if appSecrets == nil {
		appSecrets = []byte("[]")
	}
	entries = append(entries, fileEntry{Name: appSecretsFile, Data: appSecrets, Mode: 0o600, ModTime: time.Now().UTC()})
	contents = append(contents, appSecretsFile)
	if usersDBExists {
		entries = append(entries, fileEntry{Name: database.UsersDBFile, Data: usersDB, Mode: 0o640, ModTime: fileModTime(usersDBPath)})
		contents = append(contents, database.UsersDBFile)
	}

	secretPath := filepath.Join(p.Config, "secrets.yml")
	secretBytes, err := os.ReadFile(secretPath)
	if err == nil {
		secretBytes, err = blankOperatorToken(secretBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("backup: sanitize secrets.yml: %w", err)
		}
		entries = append(entries, fileEntry{Name: "secrets.yml", Data: secretBytes, Mode: 0o600, ModTime: fileModTime(secretPath)})
		contents = append(contents, "secrets.yml")
	} else if !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("backup: read secrets.yml: %w", err)
	}

	dropInDir := filepath.Join(p.Config, "server.d")
	if _, err := os.Lstat(dropInDir); os.IsNotExist(err) {
		dropInDir = filepath.Join(p.Config, "yaml.d")
	}
	for _, area := range []struct{ dir, prefix string }{
		{dir: dropInDir, prefix: "server.d/"},
		{dir: filepath.Join(p.Data, "assets"), prefix: "assets/"},
	} {
		areaEntries, err := collectDir(area.dir, area.prefix)
		if err != nil {
			return nil, nil, err
		}
		if area.prefix == "server.d/" {
			for index := range areaEntries {
				areaEntries[index].Data, err = blankOperatorToken(areaEntries[index].Data)
				if err != nil {
					return nil, nil, fmt.Errorf("backup: sanitize %s: %w", areaEntries[index].Name, err)
				}
			}
		}
		if len(areaEntries) > 0 {
			entries = append(entries, areaEntries...)
			contents = append(contents, area.prefix)
		}
	}

	templateDir := filepath.Join(p.Config, "template")
	tpl, err := collectDir(templateDir, "template/")
	if err != nil {
		return nil, nil, err
	}
	if len(tpl) > 0 {
		entries = append(entries, tpl...)
		contents = append(contents, "template/")
	}

	securityDir := filepath.Join(p.Config, "security")
	for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc", "keyservers.state"} {
		path := filepath.Join(securityDir, name)
		entry, err := collectReferencedFile(securityDir, path, "security/")
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("backup: collect security file %q: %w", name, err)
		}
		if name != "pgp.pub.asc" {
			entry.Mode = 0o600
		}
		entries = append(entries, entry)
	}
	if _, err := os.Stat(securityDir); err == nil {
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name, "security/") {
				contents = append(contents, "security/")
				break
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("backup: inspect security directory: %w", err)
	}

	themeDir := filepath.Join(p.Config, "theme")
	theme, err := collectDir(themeDir, "theme/")
	if err != nil {
		return nil, nil, err
	}
	if len(theme) > 0 {
		entries = append(entries, theme...)
		contents = append(contents, "theme/")
	}

	if opts.IncludeSSL {
		ssl, err := collectDir(p.SSL, "ssl/")
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, ssl...)
		contents = append(contents, "ssl/")
	}
	for _, external := range []struct {
		path string
		name string
	}{
		{savedConfig.Server.SSL.Cert, "ssl-external/cert"},
		{savedConfig.Server.SSL.Key, "ssl-external/key"},
	} {
		if external.path == "" || isWithin(p.SSL, external.path) {
			continue
		}
		entry, err := collectReferencedFile("", external.path, "")
		if err != nil {
			return nil, nil, fmt.Errorf("backup: collect referenced external TLS file %q: %w", external.path, err)
		}
		entry.Name = external.name
		entries = append(entries, entry)
		contents = append(contents, external.name)
	}

	if opts.IncludeData {
		data, err := collectDir(p.Data, "data/")
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, data...)
		contents = append(contents, "data/")
	}
	unique := make([]fileEntry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if _, exists := seen[entry.Name]; exists {
			continue
		}
		seen[entry.Name] = struct{}{}
		unique = append(unique, entry)
	}

	return unique, contents, nil
}

func collectReferencedFile(root, path, prefix string) (fileEntry, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fileEntry{}, err
	}
	if root != "" && !isWithin(root, resolved) {
		return fileEntry{}, fmt.Errorf("path resolves outside %s", root)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return fileEntry{}, err
	}
	if !info.Mode().IsRegular() {
		return fileEntry{}, fmt.Errorf("path is not a regular file")
	}
	name := filepath.Base(resolved)
	if root != "" {
		rel, err := filepath.Rel(root, resolved)
		if err != nil {
			return fileEntry{}, err
		}
		name = filepath.ToSlash(rel)
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		return fileEntry{}, err
	}
	return fileEntry{Name: prefix + name, Data: data, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime()}, nil
}

func isWithin(root, path string) bool {
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !filepath.IsAbs(rel) && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func blankOperatorToken(data []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 {
		return data, nil
	}
	server := yamlMapValue(document.Content[0], "server")
	token := yamlMapValue(server, "token")
	if token == nil {
		return data, nil
	}
	token.Tag = "!!str"
	token.Value = ""
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func operatorTokenFromYAML(data []byte) (string, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", err
	}
	if len(document.Content) == 0 {
		return "", nil
	}
	node := yamlMapValue(yamlMapValue(document.Content[0], "server"), "token")
	if node == nil || node.Tag == "!!null" {
		return "", nil
	}
	if node.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("server.token must be a scalar")
	}
	return node.Value, nil
}

func setOperatorToken(data []byte, token string) ([]byte, error) {
	document := yaml.Node{Kind: yaml.DocumentNode}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return nil, err
		}
	}
	if len(document.Content) == 0 {
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration root must be a mapping")
	}
	server := yamlMapValue(root, "server")
	if server == nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	}
	if server.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("server must be a mapping")
	}
	tokenNode := yamlMapValue(server, "token")
	if tokenNode == nil {
		tokenNode = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token}
		server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "token"}, tokenNode)
	} else {
		tokenNode.Kind = yaml.ScalarNode
		tokenNode.Tag = "!!str"
		tokenNode.Value = token
		tokenNode.Content = nil
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func yamlMapValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func rewriteExternalSSLPaths(data []byte, cert, key string) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration root must be a mapping")
	}
	root := document.Content[0]
	server := ensureYAMLMap(root, "server")
	ssl := ensureYAMLMap(server, "ssl")
	if cert != "" {
		setYAMLScalar(ssl, "cert", cert)
	}
	if key != "" {
		setYAMLScalar(ssl, "key", key)
	}
	return yaml.Marshal(&document)
}

func ensureYAMLMap(parent *yaml.Node, key string) *yaml.Node {
	child := yamlMapValue(parent, key)
	if child != nil {
		return child
	}
	child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
	return child
}

func setYAMLScalar(parent *yaml.Node, key, value string) {
	child := yamlMapValue(parent, key)
	if child == nil {
		child = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
		parent.Content = append(parent.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
		return
	}
	child.Kind = yaml.ScalarNode
	child.Tag = "!!str"
	child.Value = value
	child.Content = nil
}

// dbPath resolves the on-disk path for one of the SQLite database files
// under paths.Paths.DB.
func dbPath(p paths.Paths, file string) string {
	if p.DB == "" {
		return file
	}
	return filepath.Join(p.DB, file)
}

func fileModTime(path string) time.Time {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func manifestFiles(entries []fileEntry) []ManifestFile {
	files := make([]ManifestFile, 0, len(entries))
	for _, entry := range entries {
		digest := sha256.Sum256(entry.Data)
		files = append(files, ManifestFile{
			Path:   entry.Name,
			Size:   int64(len(entry.Data)),
			MTime:  entry.ModTime.Unix(),
			SHA256: hex.EncodeToString(digest[:]),
		})
	}
	return files
}

// marshalManifest renders m as the exact indented JSON shape AI.md PART 22
// documents, with a trailing newline so the file inside the archive ends
// cleanly.
func marshalManifest(m Manifest) ([]byte, error) {
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("backup: marshal manifest: %w", err)
	}
	return append(out, '\n'), nil
}

// parseManifest parses manifest.json bytes extracted from an archive.
func parseManifest(data []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: unparsable manifest.json: %v", ErrVerificationFailed, err)
	}
	return m, nil
}
