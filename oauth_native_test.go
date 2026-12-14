package auth

import (
	"errors"
	"strings"
	"testing"
)

// The wire behaviour of POST <prefix>/oauth/{provider}/native is pinned on all
// four adapters by adapter/internal/wiretest/oauth_native.go. These are the
// construction-time and pure-function halves.

func TestGoogleProviderCarriesGooglesNativeTerms(t *testing.T) {
	p := GoogleProvider("gid", "gsecret", "https://example.com/callback")
	if p.NativeJWKSURL != "https://www.googleapis.com/oauth2/v3/certs" {
		t.Errorf("NativeJWKSURL = %q, want Google's published keys", p.NativeJWKSURL)
	}
	if strings.Join(p.NativeIssuers, ",") != "https://accounts.google.com,accounts.google.com" {
		t.Errorf("NativeIssuers = %v, want both of Google's spellings", p.NativeIssuers)
	}
	// Off until the deployment names its client ids: the preset cannot know
	// them, and the redirect flow's ClientID is not necessarily one.
	if len(p.NativeAudiences) != 0 || p.nativeConfigured() {
		t.Errorf("NativeAudiences = %v, want none by default", p.NativeAudiences)
	}
	// The preset's slice is its own: a caller appending to one provider's
	// issuers does not change the next preset.
	p.NativeIssuers[0] = "changed"
	if GoogleProvider("", "", "").NativeIssuers[0] != "https://accounts.google.com" {
		t.Error("GoogleProvider shares its issuer slice between calls")
	}
}

func TestIncompleteNativeTermsFailAtConstruction(t *testing.T) {
	base := func() OAuthProvider {
		return OAuthProvider{
			Name:            "acme",
			NativeAudiences: []string{"client"},
			NativeIssuers:   []string{"https://idp.example.com"},
			NativeJWKSURL:   "https://idp.example.com/certs",
		}
	}
	if _, err := NewOAuthServiceWithConfig(base()); err != nil {
		t.Fatalf("complete native terms: %v", err)
	}
	for name, edit := range map[string]func(*OAuthProvider){
		"no keys URL":     func(p *OAuthProvider) { p.NativeJWKSURL = "" },
		"relative keys":   func(p *OAuthProvider) { p.NativeJWKSURL = "/certs" },
		"no issuers":      func(p *OAuthProvider) { p.NativeIssuers = nil },
		"an empty issuer": func(p *OAuthProvider) { p.NativeIssuers = []string{" "} },
		"an empty client": func(p *OAuthProvider) { p.NativeAudiences = []string{"client", ""} },
	} {
		t.Run(name, func(t *testing.T) {
			p := base()
			edit(&p)
			_, err := NewOAuthServiceWithConfig(p)
			var native nativeConfigError
			if !errors.As(err, &native) || native.provider != "acme" {
				t.Fatalf("err = %v, want a native-terms error naming the provider", err)
			}
			// NewOAuthService records it instead, and the redirect flow of the
			// same provider is untouched.
			svc := NewOAuthService(p)
			if svc.providerErrs["acme"] != nil {
				t.Errorf("a native-terms error blocked the redirect flow: %v", svc.providerErrs["acme"])
			}
			if svc.nativeErrs["acme"] == nil {
				t.Error("the native-terms error was not recorded against the provider")
			}
		})
	}
	// Terms without audiences are inert, not an error: that is the google
	// preset before a deployment turns native sign-in on.
	p := base()
	p.NativeAudiences = nil
	p.NativeJWKSURL = ""
	if _, err := NewOAuthServiceWithConfig(p); err != nil {
		t.Fatalf("native terms without audiences: %v", err)
	}
}

func TestNativeNonceHashIsLowercaseHexSHA256(t *testing.T) {
	// FIPS 180-2 test vector for "abc".
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := nativeNonceHash("abc"); got != want {
		t.Fatalf("nativeNonceHash(abc) = %s, want %s", got, want)
	}
}

func TestAudienceAccepted(t *testing.T) {
	accepted := []string{"web", "android"}
	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   bool
	}{
		{"one accepted audience", map[string]any{"aud": "web"}, true},
		{"one foreign audience", map[string]any{"aud": "other"}, false},
		{"no aud", map[string]any{}, false},
		{"empty aud", map[string]any{"aud": ""}, false},
		{"a number", map[string]any{"aud": 7.0}, false},
		{"array with an accepted one and an accepted azp", map[string]any{"aud": []any{"other", "web"}, "azp": "android"}, true},
		{"array with an accepted one and no azp", map[string]any{"aud": []any{"other", "web"}}, false},
		{"array with an accepted one and a foreign azp", map[string]any{"aud": []any{"web", "other"}, "azp": "other"}, false},
		{"array of one accepted", map[string]any{"aud": []any{"web"}}, true},
		{"array holding a non-string", map[string]any{"aud": []any{"web", 7.0}, "azp": "web"}, false},
	} {
		if got := audienceAccepted(tc.claims, accepted); got != tc.want {
			t.Errorf("%s: audienceAccepted = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestClaimBoolReadsBooleansAndTheirStrings(t *testing.T) {
	for _, tc := range []struct {
		in   any
		want string
	}{
		{true, "true"}, {false, "false"}, {"true", "true"}, {"false", "false"},
		{"TRUE", "nil"}, {"1", "nil"}, {nil, "nil"}, {1.0, "nil"},
	} {
		got := "nil"
		if b := claimBool(tc.in); b != nil {
			if *b {
				got = "true"
			} else {
				got = "false"
			}
		}
		if got != tc.want {
			t.Errorf("claimBool(%#v) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestNativeRefusalsMapOntoTheirWireAnswers(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want HTTPError
	}{
		{errIDTokenRequired, HTTPErrIDTokenRequired},
		{errNonceRequired, HTTPErrNonceRequired},
		{errOAuthIDTokenInvalid, HTTPErrOAuthIDTokenInvalid},
		{errOAuthNonceMismatch, HTTPErrOAuthNonceMismatch},
		{errOAuthIDTokenReplayed, HTTPErrOAuthIDTokenReplayed},
		{errOAuthProviderUnavailable, HTTPErrOAuthProviderUnavailable},
	} {
		if got := OAuthHTTPError(tc.err); got != tc.want {
			t.Errorf("OAuthHTTPError(%v) = %+v, want %+v", tc.err, got, tc.want)
		}
	}
}
