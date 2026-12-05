package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// HealthRequestBucket is one UTC hour of completed, counted HTTP requests.
type HealthRequestBucket struct {
	Hour     int64
	Requests int64
}

// HealthRequestStats is the persisted public-safe HTTP request summary.
type HealthRequestStats struct {
	Total      int64
	Requests24 int64
}

// FlushHealthRequestStats adds one process's pending counts to the shared
// database and removes buckets outside the rolling 24-hour window.
func FlushHealthRequestStats(ctx context.Context, db *DB, total int64, buckets []HealthRequestBucket, now time.Time) error {
	if db == nil {
		return errors.New("database: health request stats require an open server database")
	}
	if total < 0 {
		return errors.New("database: health request total cannot be negative")
	}
	var bucketTotal int64
	seen := make(map[int64]struct{}, len(buckets))
	for _, bucket := range buckets {
		if bucket.Hour%int64(time.Hour/time.Second) != 0 || bucket.Requests < 0 {
			return errors.New("database: invalid health request bucket")
		}
		if _, ok := seen[bucket.Hour]; ok {
			return errors.New("database: duplicate health request bucket")
		}
		seen[bucket.Hour] = struct{}{}
		if bucket.Requests > total-bucketTotal {
			return errors.New("database: health request total does not match its hourly buckets")
		}
		bucketTotal += bucket.Requests
	}
	if bucketTotal > total {
		return errors.New("database: hourly health request buckets exceed the request total")
	}

	cutoff := healthRequestHour(now).Add(-23 * time.Hour).Unix()
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if total > 0 {
			if _, err := tx.ExecContext(ctx,
				`UPDATE health_request_totals SET requests_total = requests_total + ? WHERE id = 1`, total); err != nil {
				return fmt.Errorf("database: add health request total: %w", err)
			}
		}
		for _, bucket := range buckets {
			if bucket.Requests == 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO health_request_buckets (hour, requests) VALUES (?, ?)
				ON CONFLICT (hour) DO UPDATE SET requests = requests + excluded.requests`,
				bucket.Hour, bucket.Requests); err != nil {
				return fmt.Errorf("database: add health request bucket: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM health_request_buckets WHERE hour < ?`, cutoff); err != nil {
			return fmt.Errorf("database: prune health request buckets: %w", err)
		}
		return nil
	})
}

// ReadHealthRequestStats returns the lifetime total and 24 hourly buckets.
func ReadHealthRequestStats(ctx context.Context, db *DB, now time.Time) (HealthRequestStats, error) {
	if db == nil {
		return HealthRequestStats{}, errors.New("database: health request stats require an open server database")
	}
	var result HealthRequestStats
	if err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&result.Total)
	}, `SELECT requests_total FROM health_request_totals WHERE id = 1`); err != nil {
		return HealthRequestStats{}, fmt.Errorf("database: read health request total: %w", err)
	}
	start := healthRequestHour(now).Add(-23 * time.Hour).Unix()
	end := healthRequestHour(now).Unix()
	if err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&result.Requests24)
	}, `SELECT COALESCE(SUM(requests), 0) FROM health_request_buckets WHERE hour >= ? AND hour <= ?`, start, end); err != nil {
		return HealthRequestStats{}, fmt.Errorf("database: read health request buckets: %w", err)
	}
	return result, nil
}

func healthRequestHour(value time.Time) time.Time {
	return value.UTC().Truncate(time.Hour)
}
