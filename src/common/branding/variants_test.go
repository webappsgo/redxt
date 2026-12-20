package branding

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestRasterizeLogoAndSocialCrop(t *testing.T) {
	source := image.NewRGBA(image.Rect(0, 0, 40, 20))
	for y := 0; y < 20; y++ {
		for x := 0; x < 40; x++ {
			source.Set(x, y, color.RGBA{R: 240, A: 255})
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, source); err != nil {
		t.Fatal(err)
	}
	logo, err := Rasterize(encoded.Bytes(), 50, 200, true, false)
	if err != nil {
		t.Fatal(err)
	}
	logoImage, _, err := image.Decode(bytes.NewReader(logo))
	if err != nil {
		t.Fatal(err)
	}
	if got := logoImage.Bounds().Size(); got != image.Pt(50, 200) {
		t.Fatalf("logo canvas = %v", got)
	}
	social, err := Rasterize(encoded.Bytes(), 1200, 630, true, true)
	if err != nil {
		t.Fatal(err)
	}
	socialImage, _, err := image.Decode(bytes.NewReader(social))
	if err != nil {
		t.Fatal(err)
	}
	if got := socialImage.Bounds().Size(); got != image.Pt(1200, 630) {
		t.Fatalf("social image = %v", got)
	}
}

func TestRasterizePNGBackedICO(t *testing.T) {
	icon := image.NewRGBA(image.Rect(0, 0, 16, 16))
	icon.Set(8, 8, color.RGBA{G: 255, A: 255})
	var pngData bytes.Buffer
	if err := png.Encode(&pngData, icon); err != nil {
		t.Fatal(err)
	}
	ico := make([]byte, 22+pngData.Len())
	binary.LittleEndian.PutUint16(ico[2:4], 1)
	binary.LittleEndian.PutUint16(ico[4:6], 1)
	ico[6], ico[7] = 16, 16
	binary.LittleEndian.PutUint16(ico[10:12], 1)
	binary.LittleEndian.PutUint32(ico[14:18], uint32(pngData.Len()))
	binary.LittleEndian.PutUint32(ico[18:22], 22)
	copy(ico[22:], pngData.Bytes())
	variant, err := Rasterize(ico, 32, 32, true, false)
	if err != nil {
		t.Fatal(err)
	}
	decoded, _, err := image.Decode(bytes.NewReader(variant))
	if err != nil {
		t.Fatal(err)
	}
	if got := decoded.Bounds().Size(); got != image.Pt(32, 32) {
		t.Fatalf("ICO derivative = %v", got)
	}
}

func TestRasterizeBMPBackedICO(t *testing.T) {
	dib := make([]byte, 48)
	binary.LittleEndian.PutUint32(dib[0:4], 40)
	binary.LittleEndian.PutUint32(dib[4:8], 1)
	binary.LittleEndian.PutUint32(dib[8:12], 2)
	binary.LittleEndian.PutUint16(dib[12:14], 1)
	binary.LittleEndian.PutUint16(dib[14:16], 24)
	binary.LittleEndian.PutUint32(dib[20:24], 4)
	dib[40], dib[41], dib[42] = 30, 80, 220
	ico := make([]byte, 22+len(dib))
	binary.LittleEndian.PutUint16(ico[2:4], 1)
	binary.LittleEndian.PutUint16(ico[4:6], 1)
	ico[6], ico[7] = 1, 1
	binary.LittleEndian.PutUint16(ico[10:12], 1)
	binary.LittleEndian.PutUint32(ico[14:18], uint32(len(dib)))
	binary.LittleEndian.PutUint32(ico[18:22], 22)
	copy(ico[22:], dib)
	variant, err := Rasterize(ico, 32, 32, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := image.Decode(bytes.NewReader(variant)); err != nil {
		t.Fatal(err)
	}
}
