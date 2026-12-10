package options

import (
	"errors"
	"testing"
)

func TestParseUIBrand(t *testing.T) {
	for _, tc := range []struct {
		raw, want string
	}{
		{"", UIBrandDefault},
		{"default", UIBrandDefault},
		{"lufox", UIBrandLufox},
		{"  Lufox ", UIBrandLufox},
	} {
		got, err := parseUIBrand(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("parseUIBrand(%q) = %q, %v; want %q, nil", tc.raw, got, err, tc.want)
		}
	}

	for _, raw := range []string{"netresearch", "lufox-dark", "1"} {
		_, err := parseUIBrand(raw)
		var verr ValidationError
		if !errors.As(err, &verr) || verr.Field != "ui-brand" {
			t.Errorf("parseUIBrand(%q) error = %v, want a ValidationError for ui-brand", raw, err)
		}
	}
}
