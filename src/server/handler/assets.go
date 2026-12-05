package handler

// PublicStylesheet returns the embedded public stylesheet so the static
// asset handler can serve it with the build stamp used by templates.
func PublicStylesheet() []byte {
	return append([]byte(nil), publicCSS...)
}
