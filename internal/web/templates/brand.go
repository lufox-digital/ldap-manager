package templates

import "context"

// Brand selects the look of the web UI. BrandDefault is the stock look;
// BrandLufox is the Lufox Digital preset (UI_BRAND=lufox): Lufox colours,
// self-hosted Manrope and IBM Plex fonts, the Lufox logo, Material Symbols
// icons and a footer with the legal links.
type Brand string

const (
	BrandDefault Brand = "default"
	BrandLufox   Brand = "lufox"
)

type brandKey struct{}

// WithBrand returns ctx carrying b. The server sets it once per request, so
// templates read the operator's choice without it passing through every
// view model.
func WithBrand(ctx context.Context, b Brand) context.Context {
	return context.WithValue(ctx, brandKey{}, b)
}

// isLufox reports whether ctx renders with the Lufox preset.
func isLufox(ctx context.Context) bool {
	b, _ := ctx.Value(brandKey{}).(Brand)

	return b == BrandLufox
}

// Lufox legal pages, linked from the preset's footer (checked on
// https://www.lufox.de, 2026-12-10).
const (
	lufoxImprintURL = "https://www.lufox.de/impressum/"
	lufoxPrivacyURL = "https://www.lufox.de/datenschutz/"
)
