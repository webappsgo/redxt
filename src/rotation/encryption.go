package rotation

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

var (
	ErrInvalidRotationRequest = errors.New("rotation: invalid rotation request")
	ErrRotationInProgress     = errors.New("rotation: another encryption key rotation is in progress")
	ErrSecretsUnavailable     = errors.New("rotation: secrets file is unavailable")
)

type AuditEvent func(string, map[string]any)

type Request struct {
	Reason string
	Actor  string
	IP     string
}

type Result struct {
	NewVersion    int
	PreviousUntil time.Time
	ServerRows    int64
	UsersRows     int64
}

type Service struct {
	Config   *config.Config
	ServerDB *database.DB
	UsersDB  *database.DB
	Audit    AuditEvent
}

func (s *Service) RotateEncryptionKey(ctx context.Context, request Request) (Result, error) {
	if s == nil || s.Config == nil || s.ServerDB == nil || s.UsersDB == nil || s.Audit == nil {
		return Result{}, ErrInvalidRotationRequest
	}
	request.Reason = strings.TrimSpace(request.Reason)
	if err := validateRequest(&request); err != nil {
		return Result{}, ErrInvalidRotationRequest
	}
	if s.Config.SecretsUnavailable() {
		return Result{}, ErrSecretsUnavailable
	}
	if err := database.CheckSecretRotationAvailability(ctx, s.ServerDB); err != nil {
		return Result{}, err
	}
	if err := requireNoPreviousEncryptionKey(ctx, s.ServerDB); err != nil {
		return Result{}, err
	}
	if _, _, exists, err := s.Config.StagedEncryptionKey(); err != nil {
		return Result{}, err
	} else if exists {
		return Result{}, ErrRotationInProgress
	}

	oldKey := s.Config.Server.Security.EncryptionKey
	oldVersion := s.Config.Server.Security.EncryptionKeyVersion
	oldCipher, err := security.NewCipher(oldKey, oldVersion)
	if err != nil {
		return Result{}, fmt.Errorf("rotation: active encryption key is invalid")
	}
	newKey, err := security.GenerateEncryptionKey()
	if err != nil {
		return Result{}, fmt.Errorf("rotation: generate encryption key: %w", err)
	}
	newVersion := oldVersion + 1
	newCipher, err := security.NewCipher(newKey, newVersion)
	if err != nil {
		return Result{}, fmt.Errorf("rotation: generated encryption key is invalid")
	}
	if err := s.Config.StageEncryptionKey(newKey, newVersion); err != nil {
		return Result{}, err
	}
	wrappedPrevious, err := security.WrapPreviousEncryptionKey(oldKey, newCipher)
	if err != nil {
		return Result{}, discardStageAfterFailure(s.Config, newKey, newVersion, err)
	}
	until := time.Now().UTC().Add(security.EncryptionKeyGrace)
	if err := database.StorePreviousEncryptionKey(ctx, s.ServerDB, wrappedPrevious, until); err != nil {
		if errors.Is(err, database.ErrPreviousEncryptionKeyExists) {
			return Result{}, discardStageAfterFailure(s.Config, newKey, newVersion, err)
		}
		return Result{}, fmt.Errorf("rotation: persist wrapped previous encryption key: %w", err)
	}
	if err := s.Config.ActivateStagedEncryptionKey(); err != nil {
		return Result{}, fmt.Errorf("rotation: activate staged encryption key: %w", err)
	}

	ring := security.NewKeyRing(newCipher, oldCipher)
	reencrypt := func(value string) (string, bool, error) {
		_, replacement, changed, err := ring.DecryptAndReencrypt(value)
		return replacement, changed, err
	}
	serverResult, err := database.ReencryptEncryptedValues(ctx, s.ServerDB, newVersion, reencrypt)
	if err != nil {
		return Result{}, fmt.Errorf("rotation: re-encrypt server database: %w", err)
	}
	usersResult, err := database.ReencryptEncryptedValues(ctx, s.UsersDB, newVersion, reencrypt)
	if err != nil {
		return Result{}, fmt.Errorf("rotation: re-encrypt users database: %w", err)
	}
	s.Audit("security.encryption_key_rotated", map[string]any{
		"reason": request.Reason,
		"ip":     request.IP,
		"actor":  request.Actor,
	})
	return Result{
		NewVersion:    newVersion,
		PreviousUntil: until,
		ServerRows:    serverResult.RowsReencrypted,
		UsersRows:     usersResult.RowsReencrypted,
	}, nil
}

// RotateInstallationSecret rotates the cluster-wide HMAC root and re-encrypts
// the local OpenPGP private key while preserving the previous-value grace.
func (s *Service) RotateInstallationSecret(ctx context.Context, request Request) (Result, error) {
	if s == nil || s.Config == nil || s.ServerDB == nil || s.Audit == nil {
		return Result{}, ErrInvalidRotationRequest
	}
	if err := validateRequest(&request); err != nil {
		return Result{}, err
	}
	if err := database.CheckSecretRotationAvailability(ctx, s.ServerDB); err != nil {
		return Result{}, err
	}
	if err := requireNoPreviousSecret(ctx, s.ServerDB, security.SecretInstallation); err != nil {
		return Result{}, err
	}
	oldValue, oldVersion, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
	if err != nil {
		return Result{}, err
	}
	previous, err := security.DecodeSecret(security.SecretInstallation, oldValue, oldVersion)
	if err != nil {
		return Result{}, err
	}
	newValue, err := security.GenerateSecret()
	if err != nil {
		return Result{}, err
	}
	current, err := security.DecodeSecret(security.SecretInstallation, newValue, oldVersion+1)
	if err != nil {
		return Result{}, err
	}
	configDir := filepath.Dir(s.Config.Path())
	staged, err := security.StagePGPPrivateKeyRotation(configDir, previous, current)
	if err != nil {
		return Result{}, fmt.Errorf("rotation: stage OpenPGP private key: %w", err)
	}
	until := time.Now().UTC().Add(security.InstallationGraceWindow)
	if err := database.RotateSecretWithPrevious(ctx, s.ServerDB, security.SecretInstallation, oldVersion, newValue, until); err != nil {
		if errors.Is(err, database.ErrPreviousSecretExists) || errors.Is(err, database.ErrSecretChanged) {
			return Result{}, discardInstallationStage(configDir, staged, err)
		}
		return Result{}, fmt.Errorf("rotation: persist installation secret: %w", err)
	}
	if staged {
		if err := security.ActivatePGPPrivateKeyRotation(configDir); err != nil {
			return Result{}, fmt.Errorf("rotation: activate OpenPGP private key: %w", err)
		}
		if s.ServerDB.Driver() == database.DriverPostgres {
			if err := s.publishRotatedClusterPGP(ctx, configDir); err != nil {
				return Result{}, fmt.Errorf("rotation: publish re-encrypted cluster OpenPGP key: %w", err)
			}
		}
	}
	s.Audit("security.installation_secret_rotated", map[string]any{
		"reason": request.Reason,
		"ip":     request.IP,
		"actor":  request.Actor,
	})
	return Result{NewVersion: current.Version, PreviousUntil: until}, nil
}

func (s *Service) publishRotatedClusterPGP(ctx context.Context, configDir string) error {
	public, err := security.ReadPGPPublic(configDir)
	if err != nil {
		return err
	}
	private, err := security.ReadPGPPrivateEncrypted(configDir)
	if err != nil {
		return err
	}
	cipher, err := security.NewCipher(s.Config.Server.Security.EncryptionKey, s.Config.Server.Security.EncryptionKeyVersion)
	if err != nil {
		return err
	}
	publicEncrypted, err := cipher.EncryptString(public)
	if err != nil {
		return err
	}
	privateEncrypted, err := cipher.EncryptString(private)
	if err != nil {
		return err
	}
	_, err = database.WritePGPSecretPair(ctx, s.ServerDB, "enc:"+publicEncrypted, "enc:"+privateEncrypted)
	return err
}

// RecoverInstallationSecretRotation repairs the local PGP file and shared
// cluster copy after a crash between database and filesystem updates.
func (s *Service) RecoverInstallationSecretRotation(ctx context.Context) (bool, error) {
	if s == nil || s.Config == nil || s.ServerDB == nil {
		return false, errors.New("rotation: installation secret recovery dependencies are unavailable")
	}
	value, version, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
	if err != nil {
		return false, err
	}
	current, err := security.DecodeSecret(security.SecretInstallation, value, version)
	if err != nil {
		return false, err
	}
	previousValue, previousVersion, _, previousErr := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation+"_previous")
	untilText, _, _, untilErr := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation+"_previous_until")
	var previousSecret *security.Secret
	if errors.Is(previousErr, database.ErrSecretNotFound) && errors.Is(untilErr, database.ErrSecretNotFound) {
		previousErr, untilErr = nil, nil
	} else if previousErr == nil && untilErr == nil {
		until, parseErr := time.Parse(database.TimeLayout, untilText)
		if parseErr != nil {
			return false, fmt.Errorf("rotation: parse previous installation secret deadline: %w", parseErr)
		}
		previous, decodeErr := security.DecodeSecret(security.SecretInstallation, previousValue, previousVersion)
		if decodeErr != nil {
			return false, decodeErr
		}
		previous.ExpiresAt = until
		if time.Now().UTC().Before(until) {
			previousSecret = &previous
		}
	}
	if previousErr != nil || untilErr != nil {
		return false, errors.New("rotation: previous installation secret metadata is incomplete")
	}
	configDir := filepath.Dir(s.Config.Path())
	changed, err := security.RecoverPGPPrivateKeyRotation(configDir, current, previousSecret)
	if err != nil {
		return false, err
	}
	if s.ServerDB.Driver() == database.DriverPostgres {
		if err := s.reconcileClusterPGP(ctx, configDir); err != nil {
			return changed, err
		}
	}
	return changed, nil
}

func (s *Service) reconcileClusterPGP(ctx context.Context, configDir string) error {
	stored, err := database.ReadPGPSecretPair(ctx, s.ServerDB)
	if err != nil || !stored.Found {
		return err
	}
	public, err := security.ReadPGPPublic(configDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	private, err := security.ReadPGPPrivateEncrypted(configDir)
	if err != nil {
		return err
	}
	localFingerprint, err := security.PGPFingerprint(public)
	if err != nil {
		return err
	}
	cipher, err := security.NewCipher(s.Config.Server.Security.EncryptionKey, s.Config.Server.Security.EncryptionKeyVersion)
	if err != nil {
		return err
	}
	storedPublic, err := decryptClusterSecret(cipher, stored.Public)
	if err != nil {
		return err
	}
	storedFingerprint, err := security.PGPFingerprint(storedPublic)
	if err != nil || storedFingerprint != localFingerprint {
		return nil
	}
	storedPrivate, err := decryptClusterSecret(cipher, stored.PrivateEncrypted)
	if err != nil {
		return err
	}
	if storedPrivate == private {
		return nil
	}
	publicEncrypted, err := cipher.EncryptString(public)
	if err != nil {
		return err
	}
	privateEncrypted, err := cipher.EncryptString(private)
	if err != nil {
		return err
	}
	_, err = database.WritePGPSecretPair(ctx, s.ServerDB, "enc:"+publicEncrypted, "enc:"+privateEncrypted)
	return err
}

func decryptClusterSecret(cipher *security.Cipher, value string) (string, error) {
	sealed, ok := strings.CutPrefix(value, "enc:")
	if !ok {
		return "", errors.New("rotation: cluster PGP secret is not encrypted")
	}
	return cipher.DecryptString(sealed)
}

func validateRequest(request *Request) error {
	request.Reason = strings.TrimSpace(request.Reason)
	request.Actor = strings.TrimSpace(request.Actor)
	request.IP = strings.TrimSpace(request.IP)
	if utf8.RuneCountInString(request.Reason) < 10 || utf8.RuneCountInString(request.Reason) > 500 || request.Actor == "" || request.IP == "" {
		return ErrInvalidRotationRequest
	}
	return nil
}

func requireNoPreviousSecret(ctx context.Context, db *database.DB, name string) error {
	for _, suffix := range []string{"_previous", "_previous_until"} {
		_, _, _, err := database.GetSecret(ctx, db, name+suffix)
		if err == nil {
			return database.ErrPreviousSecretExists
		}
		if !errors.Is(err, database.ErrSecretNotFound) {
			return err
		}
	}
	return nil
}

func discardInstallationStage(configDir string, staged bool, cause error) error {
	if staged {
		if err := security.DiscardPGPPrivateKeyRotation(configDir); err != nil {
			return fmt.Errorf("%w (staged private-key cleanup failed: %v)", cause, err)
		}
	}
	return cause
}

// RecoverEncryptionKeyRotation resumes a staged activation or any unfinished
// batch pass before startup exposes data-dependent services.
func (s *Service) RecoverEncryptionKeyRotation(ctx context.Context) (*security.KeyRing, Result, error) {
	if s == nil || s.Config == nil || s.ServerDB == nil || s.UsersDB == nil || s.Config.SecretsUnavailable() {
		return nil, Result{}, errors.New("rotation: recovery dependencies are unavailable")
	}
	currentKey := s.Config.Server.Security.EncryptionKey
	currentVersion := s.Config.Server.Security.EncryptionKeyVersion
	currentCipher, err := security.NewCipher(currentKey, currentVersion)
	if err != nil {
		return nil, Result{}, errors.New("rotation: active encryption key is invalid")
	}
	stagedKey, stagedVersion, staged, err := s.Config.StagedEncryptionKey()
	if err != nil {
		return nil, Result{}, err
	}
	var ring *security.KeyRing
	var until time.Time
	if staged {
		if stagedVersion != currentVersion+1 {
			return nil, Result{}, ErrRotationInProgress
		}
		if err := database.CheckSecretRotationAvailability(ctx, s.ServerDB); err != nil {
			if errors.Is(err, database.ErrClusterDegraded) {
				return security.NewKeyRing(currentCipher), Result{}, nil
			}
			return nil, Result{}, err
		}
		stagedCipher, err := security.NewCipher(stagedKey, stagedVersion)
		if err != nil {
			return nil, Result{}, errors.New("rotation: staged encryption key is invalid")
		}
		wrapped, _, _, wrappedErr := database.GetSecret(ctx, s.ServerDB, "encryption_key_previous")
		_, _, _, untilErr := database.GetSecret(ctx, s.ServerDB, "encryption_key_previous_until")
		found := wrappedErr == nil || untilErr == nil
		if wrappedErr != nil && !errors.Is(wrappedErr, database.ErrSecretNotFound) {
			return nil, Result{}, wrappedErr
		}
		if untilErr != nil && !errors.Is(untilErr, database.ErrSecretNotFound) {
			return nil, Result{}, untilErr
		}
		if found {
			if wrappedErr == nil {
				previousKey, decryptErr := stagedCipher.DecryptString(wrapped)
				if decryptErr == nil && subtle.ConstantTimeCompare([]byte(previousKey), []byte(currentKey)) != 1 {
					return nil, Result{}, database.ErrPreviousEncryptionKeyExists
				}
			}
			wrapped, err = security.WrapPreviousEncryptionKey(currentKey, stagedCipher)
			if err != nil {
				return nil, Result{}, fmt.Errorf("rotation: wrap previous key during recovery: %w", err)
			}
			until = time.Now().UTC().Add(security.EncryptionKeyGrace)
			if err := database.RecoverPreviousEncryptionKey(ctx, s.ServerDB, wrapped, until); err != nil {
				return nil, Result{}, err
			}
		} else {
			wrapped, err = security.WrapPreviousEncryptionKey(currentKey, stagedCipher)
			if err != nil {
				return nil, Result{}, fmt.Errorf("rotation: wrap previous key during recovery: %w", err)
			}
			until = time.Now().UTC().Add(security.EncryptionKeyGrace)
			if err := database.StorePreviousEncryptionKey(ctx, s.ServerDB, wrapped, until); err != nil {
				return nil, Result{}, err
			}
		}
		if err := s.Config.ActivateStagedEncryptionKey(); err != nil {
			return nil, Result{}, fmt.Errorf("rotation: activate recovered encryption key: %w", err)
		}
		ring = security.NewKeyRing(stagedCipher, currentCipher)
	} else {
		wrapped, _, _, wrappedErr := database.GetSecret(ctx, s.ServerDB, "encryption_key_previous")
		untilText, _, _, untilErr := database.GetSecret(ctx, s.ServerDB, "encryption_key_previous_until")
		if errors.Is(wrappedErr, database.ErrSecretNotFound) && errors.Is(untilErr, database.ErrSecretNotFound) {
			return security.NewKeyRing(currentCipher), Result{}, nil
		}
		if wrappedErr != nil || untilErr != nil {
			return nil, Result{}, errors.New("rotation: previous encryption key metadata is incomplete")
		}
		until, err = time.Parse(database.TimeLayout, untilText)
		if err != nil {
			return nil, Result{}, fmt.Errorf("rotation: parse previous encryption key deadline: %w", err)
		}
		if !time.Now().Before(until) {
			return security.NewKeyRing(currentCipher), Result{}, nil
		}
		previousCipher, err := security.UnwrapPreviousEncryptionKey(wrapped, currentCipher)
		if err != nil {
			return nil, Result{}, fmt.Errorf("rotation: unwrap previous encryption key: %w", err)
		}
		ring = security.NewKeyRing(currentCipher, previousCipher)
		if err := database.CheckSecretRotationAvailability(ctx, s.ServerDB); err != nil {
			if errors.Is(err, database.ErrClusterDegraded) {
				return ring, Result{}, nil
			}
			return nil, Result{}, err
		}
	}
	result, err := reencryptDatabases(ctx, s.ServerDB, s.UsersDB, ring, ring.Current().Version())
	if err != nil {
		return nil, result, err
	}
	result.NewVersion = ring.Current().Version()
	result.PreviousUntil = until
	return ring, result, nil
}

func reencryptDatabases(ctx context.Context, serverDB, usersDB *database.DB, ring *security.KeyRing, version int) (Result, error) {
	reencrypt := func(value string) (string, bool, error) {
		_, replacement, changed, err := ring.DecryptAndReencrypt(value)
		return replacement, changed, err
	}
	serverResult, err := database.ReencryptEncryptedValues(ctx, serverDB, version, reencrypt)
	if err != nil {
		return Result{ServerRows: serverResult.RowsReencrypted}, fmt.Errorf("rotation: re-encrypt server database: %w", err)
	}
	usersResult, err := database.ReencryptEncryptedValues(ctx, usersDB, version, reencrypt)
	if err != nil {
		return Result{ServerRows: serverResult.RowsReencrypted, UsersRows: usersResult.RowsReencrypted}, fmt.Errorf("rotation: re-encrypt users database: %w", err)
	}
	return Result{ServerRows: serverResult.RowsReencrypted, UsersRows: usersResult.RowsReencrypted}, nil
}

func requireNoPreviousEncryptionKey(ctx context.Context, db *database.DB) error {
	for _, name := range []string{"encryption_key_previous", "encryption_key_previous_until"} {
		_, _, _, err := database.GetSecret(ctx, db, name)
		if err == nil {
			return database.ErrPreviousEncryptionKeyExists
		}
		if !errors.Is(err, database.ErrSecretNotFound) {
			return err
		}
	}
	return nil
}

func discardStageAfterFailure(cfg *config.Config, key string, version int, cause error) error {
	if err := cfg.DiscardStagedEncryptionKey(key, version); err != nil {
		return fmt.Errorf("%w (staged key cleanup failed: %v)", cause, err)
	}
	return cause
}
