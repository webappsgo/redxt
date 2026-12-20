package store

import (
	"context"
	"errors"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

// TSIGKeyByName resolves an active TSIG identity globally. Ambiguous names
// fail closed because DNS TSIG key names do not carry an organization ID.
func (s *Store) TSIGKeyByName(ctx context.Context, name string) (model.TSIGKey, error) {
	canonical := mdns.CanonicalName(strings.TrimSpace(name))
	if _, ok := mdns.IsDomainName(canonical); !ok {
		return model.TSIGKey{}, ErrNotFound
	}
	shortName := strings.TrimSuffix(canonical, ".")
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+tsigKeyColumns+` FROM tsig_keys
		 WHERE lower(name) IN (?, ?) AND (deprecated = 0 OR lower(algorithm) IN ('hmac-md5', 'hmac-md5.sig-alg.reg.int'))
		 AND (expires_at IS NULL OR expires_at > ?) ORDER BY id LIMIT 2`,
		canonical, shortName, database.FormatTime(now()))
	if err != nil {
		return model.TSIGKey{}, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var key model.TSIGKey
	count := 0
	for rows.Next() {
		candidate, scanErr := scanTSIGKey(rows.Scan)
		if scanErr != nil {
			return model.TSIGKey{}, scanErr
		}
		count++
		if count == 1 {
			key = candidate
		}
	}
	if err := rows.Err(); err != nil {
		return model.TSIGKey{}, err
	}
	if count != 1 {
		if count > 1 {
			return model.TSIGKey{}, errors.New("store: TSIG key name is ambiguous")
		}
		return model.TSIGKey{}, ErrNotFound
	}
	return key, nil
}
