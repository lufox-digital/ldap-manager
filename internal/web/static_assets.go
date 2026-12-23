package web

import (
	"time"

	"github.com/gofiber/fiber/v3"
	fiberstatic "github.com/gofiber/fiber/v3/middleware/static"

	"github.com/netresearch/ldap-manager/internal/web/static"
)

const (
	// assetCacheForever is for a URL with the hash of the files this process
	// serves: other content has another URL.
	assetCacheForever = "public, max-age=31536000, immutable"
	// assetCacheRevalidate is for a URL whose content changes with a release:
	// the browser may keep the file and asks before each use.
	assetCacheRevalidate = "public, no-cache"

	assetVersionParam = "version"
)

// setupStaticAssets serves the embedded files below /static/v/<hash>, the
// addresses that static.URL writes into the pages, and below /static. The hash
// of another release is served as well: during a rolling upgrade, or from a page
// that is still open, a browser asks this process for it.
func setupStaticAssets(f *fiber.App) {
	f.Use(static.VersionPrefix+"/:"+assetVersionParam+"/*", serveStaticAssets())
	f.Use(static.Prefix, serveStaticAssets())
}

func serveStaticAssets() fiber.Handler {
	serve := fiberstatic.New("", fiberstatic.Config{
		FS:             static.Static,
		CacheDuration:  10 * time.Second,
		ModifyResponse: setAssetCaching,
	})

	return func(c fiber.Ctx) error {
		// Embedded files have no modification time. The file server would
		// compare the date with the year 1 and confirm every copy.
		c.Request().Header.Del(fiber.HeaderIfModifiedSince)

		return serve(c)
	}
}

// setAssetCaching sets the caching headers of a served file and answers 304
// when the browser holds the file of this release. The hash of all files serves
// as the entity tag; it is weak because the answer may be compressed.
func setAssetCaching(c fiber.Ctx) error {
	c.Response().Header.Del(fiber.HeaderLastModified)

	version := static.Version()
	if version == "" || c.Response().StatusCode() != fiber.StatusOK {
		c.Set(fiber.HeaderCacheControl, assetCacheRevalidate)

		return nil
	}

	c.Set(fiber.HeaderETag, `W/"`+version+`"`)

	if c.Params(assetVersionParam) == version {
		c.Set(fiber.HeaderCacheControl, assetCacheForever)
	} else {
		c.Set(fiber.HeaderCacheControl, assetCacheRevalidate)
	}

	if c.Req().Fresh() {
		c.Response().ResetBody()
		c.Status(fiber.StatusNotModified)
	}

	return nil
}
