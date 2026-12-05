package admin

// Stylesheet returns the embedded admin stylesheet for versioned static
// asset serving.
func Stylesheet() []byte {
	return append([]byte(nil), adminCSS...)
}

// Script returns the embedded admin script for versioned static asset
// serving.
func Script() []byte {
	return append([]byte(nil), adminJS...)
}
