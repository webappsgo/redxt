package avatar

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	testing "testing"
)

func TestProcessNormalizesRasterAndProducesConfiguredVariants(t *testing.T) {
	var encoded bytes.Buffer
	source := image.NewNRGBA(image.Rect(0, 0, 96, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 96; x++ {
			source.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 120, A: 255})
		}
	}
	if err := png.Encode(&encoded, source); err != nil {
		t.Fatal(err)
	}
	asset, err := Process(encoded.Bytes())
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if width, height := pngDimensions(t, asset.Original); width != 64 || height != 64 {
		t.Fatalf("original dimensions = %dx%d, want 64x64", width, height)
	}
	for _, size := range variantSizes {
		data, ok := asset.Variants[size]
		if !ok {
			t.Fatalf("missing %d pixel variant", size)
		}
		if width, height := pngDimensions(t, data); width != size || height != size {
			t.Fatalf("%d pixel variant dimensions = %dx%d", size, width, height)
		}
	}
}

func TestProcessAcceptsSupportedRasterEncodings(t *testing.T) {
	imageData := image.NewRGBA(image.Rect(0, 0, 64, 64))
	encoders := []struct {
		name   string
		encode func(*bytes.Buffer) error
	}{
		{name: "png", encode: func(out *bytes.Buffer) error { return png.Encode(out, imageData) }},
		{name: "jpeg", encode: func(out *bytes.Buffer) error { return jpeg.Encode(out, imageData, nil) }},
		{name: "gif", encode: func(out *bytes.Buffer) error { return gif.Encode(out, imageData, nil) }},
	}
	for _, test := range encoders {
		t.Run(test.name, func(t *testing.T) {
			var encoded bytes.Buffer
			if err := test.encode(&encoded); err != nil {
				t.Fatal(err)
			}
			if _, err := Process(encoded.Bytes()); err != nil {
				t.Fatalf("Process %s: %v", test.name, err)
			}
		})
	}
}

func TestProcessAcceptsPNGFrameInsideICO(t *testing.T) {
	var frame bytes.Buffer
	if err := png.Encode(&frame, image.NewRGBA(image.Rect(0, 0, 64, 64))); err != nil {
		t.Fatal(err)
	}
	encoded := make([]byte, 22+frame.Len())
	binary.LittleEndian.PutUint16(encoded[2:4], 1)
	binary.LittleEndian.PutUint16(encoded[4:6], 1)
	encoded[6], encoded[7] = 64, 64
	binary.LittleEndian.PutUint32(encoded[14:18], uint32(frame.Len()))
	binary.LittleEndian.PutUint32(encoded[18:22], 22)
	copy(encoded[22:], frame.Bytes())
	if _, err := Process(encoded); err != nil {
		t.Fatalf("Process ICO: %v", err)
	}
}

func TestProcessRejectsInvalidDimensionsFormatsAndOversizedInput(t *testing.T) {
	small := image.NewRGBA(image.Rect(0, 0, 63, 64))
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, small); err != nil {
		t.Fatal(err)
	}
	if _, err := Process(encoded.Bytes()); err != ErrDimensions {
		t.Fatalf("small image error = %v, want %v", err, ErrDimensions)
	}
	if _, err := Process([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)); err != ErrInvalidImage {
		t.Fatalf("SVG error = %v, want %v", err, ErrInvalidImage)
	}
	if _, err := Process(bytes.Repeat([]byte{0}, MaxUploadBytes+1)); err != ErrTooLarge {
		t.Fatalf("oversized input error = %v, want %v", err, ErrTooLarge)
	}
}

func pngDimensions(t *testing.T, encoded []byte) (int, int) {
	t.Helper()
	configuration, err := png.DecodeConfig(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("decode PNG config: %v", err)
	}
	return configuration.Width, configuration.Height
}
