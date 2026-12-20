package security

import (
	"encoding/json"
	"errors"
	"fmt"
)

// ClusterBootstrapInput contains plaintext only while a single bootstrap
// response is being assembled. Callers must not log or persist it.
type ClusterBootstrapInput struct {
	ClusterID     string
	ClusterName   string
	Database      ClusterBootstrapDatabase
	Cache         ClusterBootstrapCache
	EncryptionKey string
	Secrets       map[string]string
	TLSFiles      map[string]string
	TokenID       string
}

// ClusterBootstrapDatabase is the node-to-node database connection contract.
type ClusterBootstrapDatabase struct {
	Driver   string `json:"driver"`
	URL      string `json:"-"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Name     string `json:"name,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"-"`
	SSLMode  string `json:"sslmode,omitempty"`
	SSLCA    string `json:"ssl_ca,omitempty"`
	SSLCert  string `json:"ssl_cert,omitempty"`
	SSLKey   string `json:"ssl_key,omitempty"`
}

// ClusterBootstrapCache is the node-to-node cache connection contract.
type ClusterBootstrapCache struct {
	Type          string `json:"type"`
	URL           string `json:"-"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	DB            int    `json:"db,omitempty"`
	Username      string `json:"username,omitempty"`
	Password      string `json:"-"`
	TLS           bool   `json:"tls"`
	TLSSkipVerify bool   `json:"tls_skip_verify"`
	TLSCA         string `json:"tls_ca,omitempty"`
	TLSCert       string `json:"tls_cert,omitempty"`
	TLSKey        string `json:"tls_key,omitempty"`
}

// ClusterBootstrapPayload is the safe, encrypted PART 34 wire representation.
type ClusterBootstrapPayload struct {
	Cluster struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"cluster"`
	Database   ClusterBootstrapDatabasePayload `json:"database"`
	Cache      ClusterBootstrapCachePayload    `json:"cache"`
	Encryption struct {
		KeyEncrypted string `json:"key_encrypted"`
	} `json:"encryption"`
	Secrets struct {
		Encrypted string `json:"encrypted"`
	} `json:"secrets"`
	TLSFiles struct {
		Encrypted string `json:"encrypted"`
	} `json:"tls_files"`
	TokenID string `json:"token_id,omitempty"`
}

// ClusterBootstrapDatabasePayload exposes connection fields and encrypted
// credentials only; plaintext URL and password fields have no JSON tags.
type ClusterBootstrapDatabasePayload struct {
	Driver            string `json:"driver,omitempty"`
	Host              string `json:"host,omitempty"`
	Port              int    `json:"port,omitempty"`
	Name              string `json:"name,omitempty"`
	Username          string `json:"username,omitempty"`
	PasswordEncrypted string `json:"password_encrypted"`
	URLEncrypted      string `json:"url_encrypted,omitempty"`
	SSLMode           string `json:"sslmode,omitempty"`
	SSLCA             string `json:"ssl_ca,omitempty"`
	SSLCert           string `json:"ssl_cert,omitempty"`
	SSLKey            string `json:"ssl_key,omitempty"`
}

// ClusterBootstrapCachePayload exposes cache fields and encrypted credentials.
type ClusterBootstrapCachePayload struct {
	Type              string `json:"type,omitempty"`
	Host              string `json:"host,omitempty"`
	Port              int    `json:"port,omitempty"`
	DB                int    `json:"db,omitempty"`
	Username          string `json:"username,omitempty"`
	PasswordEncrypted string `json:"password_encrypted"`
	URLEncrypted      string `json:"url_encrypted,omitempty"`
	TLS               bool   `json:"tls"`
	TLSSkipVerify     bool   `json:"tls_skip_verify"`
	TLSCA             string `json:"tls_ca,omitempty"`
	TLSCert           string `json:"tls_cert,omitempty"`
	TLSKey            string `json:"tls_key,omitempty"`
}

// EncryptClusterBootstrap encrypts every sensitive bootstrap field with its
// own nonce and field-bound associated data.
func EncryptClusterBootstrap(token, hostname string, input ClusterBootstrapInput) (ClusterBootstrapPayload, error) {
	if input.ClusterID == "" || input.ClusterName == "" || input.EncryptionKey == "" || input.Database.Driver == "" || input.Cache.Type == "" {
		return ClusterBootstrapPayload{}, errors.New("security: incomplete cluster bootstrap data")
	}
	cipher, err := NewClusterJoinCipher(token, input.ClusterID, hostname)
	if err != nil {
		return ClusterBootstrapPayload{}, err
	}
	defer cipher.Close()
	payload := ClusterBootstrapPayload{TokenID: input.TokenID}
	payload.Cluster.ID = input.ClusterID
	payload.Cluster.Name = input.ClusterName
	if input.Database.URL != "" {
		payload.Database.URLEncrypted, err = cipher.Encrypt("database.url_encrypted", []byte(input.Database.URL))
	} else {
		payload.Database = ClusterBootstrapDatabasePayload{
			Driver: input.Database.Driver, Host: input.Database.Host, Port: input.Database.Port,
			Name: input.Database.Name, Username: input.Database.Username, SSLMode: input.Database.SSLMode,
			SSLCA: input.Database.SSLCA, SSLCert: input.Database.SSLCert, SSLKey: input.Database.SSLKey,
		}
		if input.Database.Password != "" {
			payload.Database.PasswordEncrypted, err = cipher.Encrypt("database.password_encrypted", []byte(input.Database.Password))
		}
	}
	if err != nil {
		return ClusterBootstrapPayload{}, fmt.Errorf("security: encrypt cluster database credential: %w", err)
	}
	if input.Cache.URL != "" {
		payload.Cache.URLEncrypted, err = cipher.Encrypt("cache.url_encrypted", []byte(input.Cache.URL))
	} else {
		payload.Cache = ClusterBootstrapCachePayload{
			Type: input.Cache.Type, Host: input.Cache.Host, Port: input.Cache.Port, DB: input.Cache.DB,
			Username: input.Cache.Username, TLS: input.Cache.TLS, TLSSkipVerify: input.Cache.TLSSkipVerify,
			TLSCA: input.Cache.TLSCA, TLSCert: input.Cache.TLSCert, TLSKey: input.Cache.TLSKey,
		}
		if input.Cache.Password != "" {
			payload.Cache.PasswordEncrypted, err = cipher.Encrypt("cache.password_encrypted", []byte(input.Cache.Password))
		}
	}
	if err != nil {
		return ClusterBootstrapPayload{}, fmt.Errorf("security: encrypt cluster cache credential: %w", err)
	}
	payload.Encryption.KeyEncrypted, err = cipher.Encrypt("encryption.key_encrypted", []byte(input.EncryptionKey))
	if err != nil {
		return ClusterBootstrapPayload{}, fmt.Errorf("security: encrypt cluster encryption key: %w", err)
	}
	if input.Secrets == nil {
		input.Secrets = map[string]string{}
	}
	if input.TLSFiles == nil {
		input.TLSFiles = map[string]string{}
	}
	secrets, err := json.Marshal(input.Secrets)
	if err != nil {
		return ClusterBootstrapPayload{}, fmt.Errorf("security: encode cluster bootstrap secrets: %w", err)
	}
	payload.Secrets.Encrypted, err = cipher.Encrypt("secrets.encrypted", secrets)
	if err != nil {
		return ClusterBootstrapPayload{}, fmt.Errorf("security: encrypt cluster bootstrap secrets: %w", err)
	}
	tlsFiles, err := json.Marshal(input.TLSFiles)
	if err != nil {
		return ClusterBootstrapPayload{}, fmt.Errorf("security: encode cluster bootstrap TLS files: %w", err)
	}
	payload.TLSFiles.Encrypted, err = cipher.Encrypt("tls_files.encrypted", tlsFiles)
	if err != nil {
		return ClusterBootstrapPayload{}, fmt.Errorf("security: encrypt cluster bootstrap TLS files: %w", err)
	}
	return payload, nil
}

// DecryptClusterBootstrap validates and decrypts a bootstrap response for the
// requested joining hostname. Sensitive values remain only in the returned
// in-memory structure and must not be logged.
func DecryptClusterBootstrap(token, hostname string, payload ClusterBootstrapPayload) (ClusterBootstrapInput, error) {
	input := ClusterBootstrapInput{ClusterID: payload.Cluster.ID, ClusterName: payload.Cluster.Name, TokenID: payload.TokenID}
	if input.ClusterID == "" || input.ClusterName == "" {
		return ClusterBootstrapInput{}, errors.New("security: incomplete cluster bootstrap response")
	}
	cipher, err := NewClusterJoinCipher(token, input.ClusterID, hostname)
	if err != nil {
		return ClusterBootstrapInput{}, err
	}
	defer cipher.Close()
	decrypt := func(field, encoded string) ([]byte, error) {
		plain, err := cipher.Decrypt(field, encoded)
		if err != nil {
			return nil, fmt.Errorf("security: decrypt cluster bootstrap field %s: %w", field, err)
		}
		return plain, nil
	}
	if payload.Database.URLEncrypted != "" {
		value, err := decrypt("database.url_encrypted", payload.Database.URLEncrypted)
		if err != nil {
			return ClusterBootstrapInput{}, err
		}
		input.Database.URL = string(value)
	} else {
		input.Database = ClusterBootstrapDatabase{
			Driver: payload.Database.Driver, Host: payload.Database.Host, Port: payload.Database.Port,
			Name: payload.Database.Name, Username: payload.Database.Username, SSLMode: payload.Database.SSLMode,
			SSLCA: payload.Database.SSLCA, SSLCert: payload.Database.SSLCert, SSLKey: payload.Database.SSLKey,
		}
		if payload.Database.PasswordEncrypted != "" {
			value, err := decrypt("database.password_encrypted", payload.Database.PasswordEncrypted)
			if err != nil {
				return ClusterBootstrapInput{}, err
			}
			input.Database.Password = string(value)
		}
	}
	if payload.Cache.URLEncrypted != "" {
		value, err := decrypt("cache.url_encrypted", payload.Cache.URLEncrypted)
		if err != nil {
			return ClusterBootstrapInput{}, err
		}
		input.Cache.URL = string(value)
	} else {
		input.Cache = ClusterBootstrapCache{
			Type: payload.Cache.Type, Host: payload.Cache.Host, Port: payload.Cache.Port, DB: payload.Cache.DB,
			Username: payload.Cache.Username, TLS: payload.Cache.TLS, TLSSkipVerify: payload.Cache.TLSSkipVerify,
			TLSCA: payload.Cache.TLSCA, TLSCert: payload.Cache.TLSCert, TLSKey: payload.Cache.TLSKey,
		}
		if payload.Cache.PasswordEncrypted != "" {
			value, err := decrypt("cache.password_encrypted", payload.Cache.PasswordEncrypted)
			if err != nil {
				return ClusterBootstrapInput{}, err
			}
			input.Cache.Password = string(value)
		}
	}
	key, err := decrypt("encryption.key_encrypted", payload.Encryption.KeyEncrypted)
	if err != nil {
		return ClusterBootstrapInput{}, err
	}
	input.EncryptionKey = string(key)
	secrets, err := decrypt("secrets.encrypted", payload.Secrets.Encrypted)
	if err != nil {
		return ClusterBootstrapInput{}, err
	}
	input.Secrets = make(map[string]string)
	if err := json.Unmarshal(secrets, &input.Secrets); err != nil || input.Secrets == nil {
		return ClusterBootstrapInput{}, errors.New("security: invalid cluster bootstrap secrets")
	}
	tlsFiles, err := decrypt("tls_files.encrypted", payload.TLSFiles.Encrypted)
	if err != nil {
		return ClusterBootstrapInput{}, err
	}
	input.TLSFiles = make(map[string]string)
	if err := json.Unmarshal(tlsFiles, &input.TLSFiles); err != nil || input.TLSFiles == nil {
		return ClusterBootstrapInput{}, errors.New("security: invalid cluster bootstrap TLS files")
	}
	if input.Database.URL == "" && input.Database.Driver == "" || input.Cache.URL == "" && input.Cache.Type == "" || input.EncryptionKey == "" {
		return ClusterBootstrapInput{}, errors.New("security: incomplete cluster bootstrap response")
	}
	return input, nil
}
