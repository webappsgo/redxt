package config

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// ToastRuntimeStamp changes when the served toast timing or position changes.
func (c *Config) ToastRuntimeStamp() string {
	if c == nil {
		return "default"
	}
	webUI := c.Server.Notifications.WebUI
	value := strconv.FormatInt(int64(webUI.Duration), 10) + ":" +
		strconv.FormatInt(int64(webUI.WarningDuration), 10) + ":" + webUI.Position
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}
