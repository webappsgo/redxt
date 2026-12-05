package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"time"
)

const SecurityIDWindow = 48 * time.Hour

// SecurityID derives the public security-report identifier for one 48-hour
// time window from the installation secret.
func SecurityID(secret []byte, at time.Time) (string, int64) {
	window := at.UTC().Unix() / int64(SecurityIDWindow.Seconds())
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(strconv.FormatInt(window, 10)))
	return hex.EncodeToString(mac.Sum(nil))[:16], window
}

// VerifySecurityID accepts an identifier from the current or immediately
// preceding 48-hour window, using constant-time comparisons.
func VerifySecurityID(secret []byte, supplied string, at time.Time) (int64, bool) {
	current := at.UTC().Unix() / int64(SecurityIDWindow.Seconds())
	valid := 0
	matched := int64(0)
	for _, window := range []int64{current, current - 1} {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte(strconv.FormatInt(window, 10)))
		candidate := hex.EncodeToString(mac.Sum(nil))[:16]
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(supplied)) == 1 {
			valid = 1
			matched = window
		}
	}
	return matched, valid == 1
}
