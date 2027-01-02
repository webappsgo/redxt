package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/branding"
	"github.com/webappsgo/redxt/src/common/urlutil"
	"github.com/webappsgo/redxt/src/pwa"
	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/template"
)

func (h *Handler) applyBranding(page *template.Page, r *http.Request) {
	cfg := h.config
	branding, seo := cfg.Server.Branding, cfg.Server.SEO
	title := strings.TrimSpace(branding.Title)
	if title == "" {
		title = cfg.Server.ApplicationName
	}
	tagline := branding.Tagline.Resolve(page.Language, cfg.Server.I18n.DefaultLanguage)
	description := branding.Description.Resolve(page.Language, cfg.Server.I18n.DefaultLanguage)
	if description == "" {
		description = tagline
	}
	page.AppName = title
	page.BrandTitle = title
	page.DocumentTitle = title
	if tagline != "" {
		page.DocumentTitle += seo.TitleSeparator + tagline
	}
	page.MetaDescription = description
	page.SEOKeywords = strings.Join(seo.Keywords, ", ")
	page.SEOAuthor = seo.Author
	page.RobotsDirective = redxtserver.RobotsDirective(cfg, r.URL.Path)
	page.CanonicalURL = h.publicURLs.BuildURL(r, r.URL.EscapedPath())
	if seo.Canonical != "" {
		if base, err := url.Parse(seo.Canonical); err == nil {
			base.Path = strings.TrimRight(base.Path, "/") + r.URL.EscapedPath()
			base.RawPath = ""
			base.RawQuery = ""
			base.Fragment = ""
			page.CanonicalURL = base.String()
		}
	}
	page.BrandLogoURL = h.brandingImageURL(r, branding.Logo)
	if page.BrandLogoURL == "" && branding.Logo != "" {
		page.BrandLogoURL = "/static/icons/icon-192.png?v=" + page.BuildStamp
	}
	page.BrandLogoMobileURL = h.brandingVariantURL(r, branding.Logo, "logo-50", 50, 0, false)
	page.BrandLogoDesktopURL = h.brandingVariantURL(r, branding.Logo, "logo-200", 200, 0, false)
	if page.BrandLogoDesktopURL == "" {
		page.BrandLogoDesktopURL = page.BrandLogoURL
	}
	if page.BrandLogoMobileURL == "" {
		page.BrandLogoMobileURL = page.BrandLogoURL
	}
	page.FaviconURL = h.brandingImageURL(r, branding.Favicon)
	for _, size := range []int{16, 32, 48, 180, 192, 512} {
		variant := h.brandingVariantURL(r, branding.Favicon, fmt.Sprintf("favicon-%d", size), size, size, false)
		if variant == "" {
			variant = fmt.Sprintf("/static/icons/icon-%d.png?v=%s", size, page.BuildStamp)
		}
		page.FaviconVariants = append(page.FaviconVariants, template.FaviconVariantView{Size: fmt.Sprintf("%dx%d", size, size), URL: variant})
		if size == 180 {
			page.FaviconAppleURL = variant
		}
	}
	if page.FaviconAppleURL == "" {
		page.FaviconAppleURL = "/static/icons/icon-180.png?v=" + page.BuildStamp
	}
	if page.FaviconURL == "" {
		page.FaviconURL = "/static/icons/icon-192.png?v=" + page.BuildStamp
	}
	page.OGImageURL = h.brandingVariantURL(r, seo.OpenGraph.Image, "og-1200x630", 1200, 630, true)
	if page.OGImageURL == "" {
		page.OGImageURL = h.brandingImageURL(r, seo.OpenGraph.Image)
	}
	if page.OGImageURL == "" && seo.OpenGraph.Image != "" {
		page.OGImageURL = "/static/icons/icon-512.png?v=" + page.BuildStamp
	}
	page.OpenGraphEnabled = seo.OpenGraph.Enabled
	page.OpenGraphType = seo.OpenGraph.Type
	page.OpenGraphSite = seo.OpenGraph.SiteName
	if page.OpenGraphSite == "" {
		page.OpenGraphSite = title
	}
	page.TwitterEnabled = seo.Twitter.Enabled
	page.TwitterCard = seo.Twitter.Card
	page.TwitterHandle = seo.Twitter.Site
	page.TwitterCreator = seo.Twitter.Creator
	for _, name := range sortedStringKeys(seo.MetaTags) {
		if generatedMetaName(name) {
			continue
		}
		page.ExtraMetaTags = append(page.ExtraMetaTags, template.MetaTagView{Name: name, Content: seo.MetaTags[name]})
	}
	verification := seo.Verification
	for _, value := range []template.MetaTagView{
		{Name: "google-site-verification", Content: verification.Google},
		{Name: "msvalidate.01", Content: verification.Bing},
		{Name: "yandex-verification", Content: verification.Yandex},
		{Name: "baidu-site-verification", Content: verification.Baidu},
		{Name: "p:domain_verify", Content: verification.Pinterest},
		{Property: "fb:domain_verification", Content: verification.Facebook},
	} {
		if value.Content != "" {
			page.VerificationTags = append(page.VerificationTags, value)
		}
	}
	for _, value := range verification.Custom {
		if value.Name != "" && value.Content != "" {
			page.VerificationTags = append(page.VerificationTags, template.MetaTagView{Name: value.Name, Content: value.Content})
		}
	}
}

func (h *Handler) brandingImageURL(r *http.Request, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "data:") {
		return value
	}
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		if h.brandingCacheDir == "" {
			return ""
		}
		digest := sha256.Sum256([]byte(value))
		key := hex.EncodeToString(digest[:])
		directory := filepath.Join(h.brandingCacheDir, "branding-images")
		if candidate, ok := cachedBrandingImage(directory, key, time.Now()); ok {
			return "/branding-cache/" + candidate
		}
		data, mediaType, err := urlutil.FetchRemoteImage(r.Context(), value)
		if err != nil {
			return ""
		}
		ext := map[string]string{"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/x-icon": ".ico", "image/vnd.microsoft.icon": ".ico", "image/svg+xml": ".svg"}[mediaType]
		if ext == "" {
			return ""
		}
		name := key + ext
		if os.MkdirAll(directory, 0700) != nil {
			return ""
		}
		info, err := os.Lstat(directory)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || os.Chmod(directory, 0700) != nil {
			return ""
		}
		path := filepath.Join(directory, name)
		if err := writeBrandingCache(path, data); err != nil {
			return ""
		}
		return "/branding-cache/" + name
	}
	return "/branding-assets/" + url.PathEscape(value)
}

func (h *Handler) brandingVariantURL(r *http.Request, value, variant string, width, height int, crop bool) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var source []byte
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		urlPath := h.brandingImageURL(r, value)
		name := filepath.Base(urlPath)
		if name == "." || name == "/" || strings.Contains(name, "..") {
			return h.embeddedBrandingVariant(variant, width, height, crop)
		}
		data, err := os.ReadFile(filepath.Join(h.brandingCacheDir, "branding-images", name))
		if err != nil {
			return h.embeddedBrandingVariant(variant, width, height, crop)
		}
		source = data
	} else if strings.HasPrefix(value, "data:") {
		comma := strings.IndexByte(value, ',')
		if comma < 0 {
			return h.embeddedBrandingVariant(variant, width, height, crop)
		}
		payload := value[comma+1:]
		var err error
		if strings.Contains(strings.ToLower(value[:comma]), ";base64") {
			source, err = base64.StdEncoding.DecodeString(payload)
		} else {
			var decoded string
			decoded, err = url.PathUnescape(payload)
			source = []byte(decoded)
		}
		if err != nil || len(source) == 0 || len(source) > 256<<10 {
			return h.embeddedBrandingVariant(variant, width, height, crop)
		}
	} else {
		if filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || h.brandingDataDir == "" {
			return h.embeddedBrandingVariant(variant, width, height, crop)
		}
		path := filepath.Join(h.brandingDataDir, "assets", value)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 256<<10 {
			return h.embeddedBrandingVariant(variant, width, height, crop)
		}
		source, err = os.ReadFile(path)
		if err != nil {
			return h.embeddedBrandingVariant(variant, width, height, crop)
		}
	}
	if h.brandingCacheDir == "" {
		return ""
	}
	digest := sha256.Sum256(source)
	name := hex.EncodeToString(digest[:]) + "-" + variant + ".png"
	directory := filepath.Join(h.brandingCacheDir, "branding-images")
	path := filepath.Join(directory, name)
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 2<<20 {
		return "/branding-cache/" + name
	}
	data, err := branding.Rasterize(source, width, height, true, crop)
	if err != nil {
		return h.embeddedBrandingVariant(variant, width, height, crop)
	}
	if os.MkdirAll(directory, 0700) != nil {
		return ""
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 || os.Chmod(directory, 0700) != nil {
		return ""
	}
	if err := writeBrandingCache(path, data); err != nil {
		return ""
	}
	return "/branding-cache/" + name
}

func (h *Handler) embeddedBrandingVariant(variant string, width, height int, crop bool) string {
	if h.brandingCacheDir == "" {
		return ""
	}
	source := pwa.DefaultIconPNG(512)
	data, err := branding.Rasterize(source, width, height, true, crop)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(append(source, []byte("-embedded-default")...))
	name := hex.EncodeToString(digest[:]) + "-" + variant + ".png"
	directory := filepath.Join(h.brandingCacheDir, "branding-images")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return ""
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || os.Chmod(directory, 0700) != nil {
		return ""
	}
	if err := writeBrandingCache(filepath.Join(directory, name), data); err != nil {
		return ""
	}
	return "/branding-cache/" + name
}

func cachedBrandingImage(directory, key string, now time.Time) (string, bool) {
	for _, ext := range []string{".png", ".jpg", ".webp", ".ico", ".svg"} {
		name := key + ext
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<10 {
			continue
		}
		age := now.Sub(info.ModTime())
		if age >= 0 && age < 24*time.Hour {
			return name, true
		}
	}
	return "", false
}

func writeBrandingCache(path string, data []byte) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("branding cache target is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".branding-*")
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

func sortedStringKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func generatedMetaName(name string) bool {
	switch name {
	case "description", "keywords", "author", "robots", "viewport":
		return true
	default:
		return false
	}
}
