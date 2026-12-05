// Package avatar validates, normalizes, and resizes user supplied avatars.
package avatar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"

	"golang.org/x/image/bmp"
	xdraw "golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

const MaxUploadBytes = 2 << 20

var (
	ErrInvalidImage = errors.New("avatar: unsupported or invalid image")
	ErrDimensions   = errors.New("avatar: image dimensions are outside the allowed range")
	ErrTooLarge     = errors.New("avatar: image exceeds the maximum upload size")
)

var variantSizes = [...]int{256, 128, 64, 32}

// Asset contains metadata-free PNG encodings of an avatar and its display sizes.
type Asset struct {
	Original []byte
	Variants map[int][]byte
}

// Process validates encoded image bytes and returns a square PNG original plus
// all generated sizes. The source metadata is discarded during re-encoding.
func Process(encoded []byte) (Asset, error) {
	if len(encoded) == 0 {
		return Asset{}, ErrInvalidImage
	}
	if len(encoded) > MaxUploadBytes {
		return Asset{}, ErrTooLarge
	}
	decoded, format, err := decode(encoded)
	if err != nil {
		return Asset{}, ErrInvalidImage
	}
	switch format {
	case "png", "jpeg", "gif", "bmp", "webp", "ico":
	default:
		return Asset{}, ErrInvalidImage
	}
	bounds := decoded.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	if width < 64 || height < 64 || width <= 0 || height <= 0 {
		return Asset{}, ErrDimensions
	}
	if uint64(width)*uint64(height) > 64*1024*1024 {
		return Asset{}, ErrDimensions
	}
	side := min(width, height)
	left := bounds.Min.X + (width-side)/2
	top := bounds.Min.Y + (height-side)/2
	cropped := image.NewNRGBA(image.Rect(0, 0, side, side))
	draw.Draw(cropped, cropped.Bounds(), decoded, image.Pt(left, top), draw.Src)
	originalSide := min(side, 1024)
	original, err := encodePNG(scale(cropped, originalSide))
	if err != nil {
		return Asset{}, err
	}
	asset := Asset{Original: original, Variants: make(map[int][]byte, len(variantSizes))}
	for _, size := range variantSizes {
		variant, err := encodePNG(scale(cropped, size))
		if err != nil {
			return Asset{}, err
		}
		asset.Variants[size] = variant
	}
	return asset, nil
}

func decode(encoded []byte) (image.Image, string, error) {
	if len(encoded) >= 6 && binary.LittleEndian.Uint16(encoded[:2]) == 0 && binary.LittleEndian.Uint16(encoded[2:4]) == 1 {
		return decodeICO(encoded)
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(encoded))
	if err != nil {
		return nil, "", err
	}
	if config.Width <= 0 || config.Height <= 0 || uint64(config.Width)*uint64(config.Height) > 64*1024*1024 {
		return nil, "", ErrDimensions
	}
	imageData, decodedFormat, err := image.Decode(bytes.NewReader(encoded))
	if err != nil {
		return nil, "", err
	}
	if decodedFormat != format {
		return nil, "", ErrInvalidImage
	}
	return imageData, format, nil
}

func decodeICO(encoded []byte) (image.Image, string, error) {
	if len(encoded) < 22 {
		return nil, "", ErrInvalidImage
	}
	count := int(binary.LittleEndian.Uint16(encoded[4:6]))
	if count < 1 || count > 256 || 6+count*16 > len(encoded) {
		return nil, "", ErrInvalidImage
	}
	bestOffset, bestLength, bestArea := 0, 0, -1
	for index := range count {
		entry := encoded[6+index*16 : 6+(index+1)*16]
		width, height := int(entry[0]), int(entry[1])
		if width == 0 {
			width = 256
		}
		if height == 0 {
			height = 256
		}
		length := uint64(binary.LittleEndian.Uint32(entry[8:12]))
		offset := uint64(binary.LittleEndian.Uint32(entry[12:16]))
		if width <= 0 || height <= 0 || uint64(width)*uint64(height) > 64*1024*1024 || length == 0 || offset+length > uint64(len(encoded)) {
			continue
		}
		area := width * height
		if area > bestArea {
			bestArea, bestOffset, bestLength = area, int(offset), int(length)
		}
	}
	if bestArea < 0 {
		return nil, "", ErrInvalidImage
	}
	frame := encoded[bestOffset : bestOffset+bestLength]
	if len(frame) >= 8 && bytes.Equal(frame[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		img, format, err := image.Decode(bytes.NewReader(frame))
		if err != nil || format != "png" {
			return nil, "", ErrInvalidImage
		}
		return img, "ico", nil
	}
	img, err := decodeICOBitmap(frame)
	if err != nil {
		return nil, "", err
	}
	return img, "ico", nil
}

func decodeICOBitmap(frame []byte) (image.Image, error) {
	if len(frame) < 40 {
		return nil, ErrInvalidImage
	}
	headerSize := uint64(binary.LittleEndian.Uint32(frame[:4]))
	if headerSize < 40 || headerSize > uint64(len(frame)) {
		return nil, ErrInvalidImage
	}
	width := int32(binary.LittleEndian.Uint32(frame[4:8]))
	doubledHeight := int32(binary.LittleEndian.Uint32(frame[8:12]))
	if width <= 0 || doubledHeight <= 0 || doubledHeight%2 != 0 {
		return nil, ErrInvalidImage
	}
	height := doubledHeight / 2
	if uint64(width)*uint64(height) > 64*1024*1024 {
		return nil, ErrDimensions
	}
	dib := append([]byte(nil), frame...)
	binary.LittleEndian.PutUint32(dib[8:12], uint32(height))
	bitsPerPixel := binary.LittleEndian.Uint16(dib[14:16])
	colorsUsed := binary.LittleEndian.Uint32(dib[32:36])
	colors := uint64(colorsUsed)
	if colors == 0 && bitsPerPixel <= 8 {
		colors = uint64(1) << bitsPerPixel
	}
	compression := binary.LittleEndian.Uint32(dib[16:20])
	paletteBytes := colors * 4
	maskBytes := uint64(0)
	if headerSize == 40 && (compression == 3 || compression == 6) {
		maskBytes = 12
		if compression == 6 {
			maskBytes = 16
		}
	}
	offset := uint64(14) + headerSize + paletteBytes + maskBytes
	if offset > uint64(^uint32(0)) || offset < 14 || offset-14 > uint64(len(frame)) {
		return nil, ErrInvalidImage
	}
	bmpData := make([]byte, 14+len(dib))
	copy(bmpData[14:], dib)
	bmpData[0], bmpData[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(bmpData[2:6], uint32(len(bmpData)))
	binary.LittleEndian.PutUint32(bmpData[10:14], uint32(offset))
	img, err := bmp.Decode(bytes.NewReader(bmpData))
	if err != nil {
		return nil, err
	}
	return img, nil
}

func scale(source image.Image, size int) *image.NRGBA {
	destination := image.NewNRGBA(image.Rect(0, 0, size, size))
	xdraw.CatmullRom.Scale(destination, destination.Bounds(), source, source.Bounds(), xdraw.Over, nil)
	return destination
}

func encodePNG(imageData image.Image) ([]byte, error) {
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, imageData); err != nil {
		return nil, err
	}
	return encoded.Bytes(), nil
}
