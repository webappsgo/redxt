package branding

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"runtime"

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
	"golang.org/x/image/bmp"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

// Rasterize decodes a supported static image and emits a PNG derivative.
func Rasterize(data []byte, width, height int, fit, crop bool) ([]byte, error) {
	if width < 1 || height < 0 || width > 2048 || height > 2048 {
		return nil, fmt.Errorf("invalid image dimensions")
	}
	source, err := decodeBoundedImage(data)
	if err != nil {
		if iconImage, icoErr := decodeICO(data); icoErr == nil {
			source = iconImage
		} else {
			icon, svgErr := oksvg.ReadIconStream(bytes.NewReader(data), oksvg.StrictErrorMode)
			if svgErr != nil || icon.ViewBox.W <= 0 || icon.ViewBox.H <= 0 {
				return nil, err
			}
			if height == 0 {
				height = max(1, int(math.Round(float64(width)*icon.ViewBox.H/icon.ViewBox.W)))
			}
			canvas := image.NewRGBA(image.Rect(0, 0, width, height))
			if fit || crop {
				scale := math.Min(float64(width)/icon.ViewBox.W, float64(height)/icon.ViewBox.H)
				if crop {
					scale = math.Max(float64(width)/icon.ViewBox.W, float64(height)/icon.ViewBox.H)
				}
				dw, dh := icon.ViewBox.W*scale, icon.ViewBox.H*scale
				icon.SetTarget((float64(width)-dw)/2, (float64(height)-dh)/2, dw, dh)
			} else {
				icon.SetTarget(0, 0, float64(width), float64(height))
			}
			dasher := rasterx.NewDasher(width, height, rasterx.NewScannerGV(width, height, canvas, canvas.Bounds()))
			icon.Draw(dasher, 1)
			return encodePNG(canvas)
		}
	}
	if height == 0 {
		height = max(1, int(math.Round(float64(width)*float64(source.Bounds().Dy())/float64(source.Bounds().Dx()))))
	}
	if !fit && !crop {
		return nil, fmt.Errorf("image transform mode required")
	}
	if crop {
		source = centerCrop(source, width, height)
		out := image.NewRGBA(image.Rect(0, 0, width, height))
		draw.CatmullRom.Scale(out, out.Bounds(), source, source.Bounds(), draw.Over, nil)
		return encodePNG(out)
	}
	bounds := source.Bounds()
	scale := math.Min(float64(width)/float64(bounds.Dx()), float64(height)/float64(bounds.Dy()))
	dw, dh := int(math.Round(float64(bounds.Dx())*scale)), int(math.Round(float64(bounds.Dy())*scale))
	if dw < 1 {
		dw = 1
	}
	if dh < 1 {
		dh = 1
	}
	out := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.CatmullRom.Scale(out, image.Rect((width-dw)/2, (height-dh)/2, (width-dw)/2+dw, (height-dh)/2+dh), source, bounds, draw.Over, nil)
	return encodePNG(out)
}

func decodeBoundedImage(data []byte) (image.Image, error) {
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if config.Width < 1 || config.Height < 1 || config.Width > 4096 || config.Height > 4096 || int64(config.Width)*int64(config.Height) > 16<<20 {
		return nil, fmt.Errorf("image dimensions exceed branding limits")
	}
	decoded, _, err := image.Decode(bytes.NewReader(data))
	return decoded, err
}

func decodeICO(data []byte) (image.Image, error) {
	if len(data) < 22 || binary.LittleEndian.Uint16(data[:2]) != 0 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		return nil, fmt.Errorf("invalid ICO header")
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count == 0 || count > 256 || len(data) < 6+count*16 {
		return nil, fmt.Errorf("invalid ICO directory")
	}
	var best image.Image
	bestArea := 0
	for i := 0; i < count; i++ {
		entry := data[6+i*16 : 6+(i+1)*16]
		width, height := int(entry[0]), int(entry[1])
		if width == 0 {
			width = 256
		}
		if height == 0 {
			height = 256
		}
		size := int(binary.LittleEndian.Uint32(entry[8:12]))
		offset := int(binary.LittleEndian.Uint32(entry[12:16]))
		if size <= 0 || offset < 6+count*16 || offset > len(data) || size > len(data)-offset {
			continue
		}
		content := data[offset : offset+size]
		if decoded, err := decodeBoundedImage(content); err == nil {
			if width*height > bestArea {
				best, bestArea = decoded, width*height
			}
			continue
		}
		if len(content) < 40 || binary.LittleEndian.Uint32(content[:4]) < 40 {
			continue
		}
		dib := append([]byte(nil), content...)
		biHeight := int32(binary.LittleEndian.Uint32(dib[8:12]))
		if biHeight <= 0 {
			continue
		}
		binary.LittleEndian.PutUint32(dib[8:12], uint32(biHeight/2))
		bits := binary.LittleEndian.Uint16(dib[14:16])
		colors := binary.LittleEndian.Uint32(dib[32:36])
		if colors == 0 && bits <= 8 {
			colors = 1 << bits
		}
		offsetBits := 14 + int(binary.LittleEndian.Uint32(dib[:4])) + int(colors)*4
		bmpFile := make([]byte, 14+len(dib))
		bmpFile[0], bmpFile[1] = 'B', 'M'
		binary.LittleEndian.PutUint32(bmpFile[2:6], uint32(len(bmpFile)))
		binary.LittleEndian.PutUint32(bmpFile[10:14], uint32(offsetBits))
		copy(bmpFile[14:], dib)
		bmpConfig, _, configErr := image.DecodeConfig(bytes.NewReader(bmpFile))
		if configErr != nil || bmpConfig.Width < 1 || bmpConfig.Height < 1 || bmpConfig.Width > 4096 || bmpConfig.Height > 4096 || int64(bmpConfig.Width)*int64(bmpConfig.Height) > 16<<20 {
			continue
		}
		decoded, err := bmp.Decode(bytes.NewReader(bmpFile))
		if err == nil && width*height > bestArea {
			best, bestArea = decoded, width*height
		}
	}
	if best == nil {
		return nil, fmt.Errorf("ICO has no decodable image entry")
	}
	return best, nil
}

func centerCrop(src image.Image, width, height int) image.Image {
	b := src.Bounds()
	ratio := math.Max(float64(width)/float64(b.Dx()), float64(height)/float64(b.Dy()))
	dw, dh := int(math.Ceil(float64(b.Dx())*ratio)), int(math.Ceil(float64(b.Dy())*ratio))
	resized := image.NewRGBA(image.Rect(0, 0, dw, dh))
	draw.CatmullRom.Scale(resized, resized.Bounds(), src, b, draw.Over, nil)
	return subImage{Image: resized, rect: image.Rect((dw-width)/2, (dh-height)/2, (dw-width)/2+width, (dh-height)/2+height)}
}

type subImage struct {
	image.Image
	rect image.Rectangle
}

func (s subImage) Bounds() image.Rectangle { return image.Rect(0, 0, s.rect.Dx(), s.rect.Dy()) }
func (s subImage) At(x, y int) color.Color { return s.Image.At(x+s.rect.Min.X, y+s.rect.Min.Y) }

func encodePNG(src image.Image) ([]byte, error) {
	var out bytes.Buffer
	if err := png.Encode(&out, src); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// GenerateVariants writes the complete cached image set for one uploaded asset.
func GenerateVariants(directory string, source []byte, kind string) ([]string, error) {
	if len(source) == 0 || len(source) > 256<<10 || directory == "" {
		return nil, fmt.Errorf("invalid branding variant source")
	}
	type variant struct {
		name          string
		width, height int
		crop          bool
	}
	var variants []variant
	switch kind {
	case "logo":
		variants = []variant{{name: "logo-200", width: 200}, {name: "logo-50", width: 50}}
	case "favicon":
		for _, size := range []int{16, 32, 48, 180, 192, 512} {
			variants = append(variants, variant{name: fmt.Sprintf("favicon-%d", size), width: size, height: size})
		}
	case "og_image":
		variants = []variant{{name: "og-1200x630", width: 1200, height: 630, crop: true}}
	default:
		return nil, fmt.Errorf("unknown branding image kind")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("branding cache path is not a directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(source)
	paths := make([]string, 0, len(variants))
	for _, item := range variants {
		data, err := Rasterize(source, item.width, item.height, true, item.crop)
		if err != nil {
			for _, generated := range paths {
				_ = os.Remove(generated)
			}
			return nil, err
		}
		path := filepath.Join(directory, hex.EncodeToString(digest[:])+"-"+item.name+".png")
		if err := writeVariant(path, data); err != nil {
			for _, generated := range paths {
				_ = os.Remove(generated)
			}
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}

func writeVariant(path string, data []byte) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("branding variant target is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".branding-variant-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return os.Rename(tmpName, path)
}
