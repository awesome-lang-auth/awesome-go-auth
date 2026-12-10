package wiretest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"
)

// accessClaims decodes the payload of an access token without verifying it:
// the routes under test already verified it by answering, and what is checked
// here is what the token says, not whether it is genuine.
func accessClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("access token has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode the payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("unmarshal the payload: %v", err)
	}
	return claims
}

// assertAMR checks the access token's amr claim, in order, and that auth_time
// is present and not after iat.
func assertAMR(t *testing.T, token string, want ...string) map[string]any {
	t.Helper()
	claims := accessClaims(t, token)
	raw, ok := claims[auth.ClaimAMR].([]any)
	if !ok {
		t.Fatalf("amr = %#v (%T), want %v", claims[auth.ClaimAMR], claims[auth.ClaimAMR], want)
	}
	got := make([]string, 0, len(raw))
	for _, v := range raw {
		s, _ := v.(string)
		got = append(got, s)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("amr = %v, want %v", got, want)
	}
	authTime, ok := claims[auth.ClaimAuthTime].(float64)
	if !ok || authTime <= 0 {
		t.Fatalf("auth_time = %#v, want a NumericDate", claims[auth.ClaimAuthTime])
	}
	if iat, _ := claims["iat"].(float64); authTime > iat {
		t.Fatalf("auth_time %v is after iat %v", authTime, iat)
	}
	return claims
}

func bearerTokens(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	AssertStatus(t, rec, http.StatusOK)
	body := Body(t, rec)
	access, _ := body["accessToken"].(string)
	refresh, _ := body["refreshToken"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("body = %v, want accessToken and refreshToken", body)
	}
	return access, refresh
}

// testAuthenticationMethods pins ADR U8 of the TourismApp integration: every
// access token says how its session was authenticated (RFC 8176 amr) and when
// (OIDC auth_time), and a refresh keeps both.
func testAuthenticationMethods(t *testing.T, mount Mounter) {
	t.Run("a password-only login carries amr [pwd]", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		env.Seed("amrpwd@example.com")
		req := env.Request(http.MethodPost, "/login", credentials("amrpwd@example.com"))
		req.Header.Set(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
		access, _ := bearerTokens(t, env.Do(req))
		assertAMR(t, access, auth.AMRPassword)
	})

	t.Run("a password and TOTP login carries amr [pwd otp], and refresh keeps it", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		secret := enrolledTOTPEnv(t, env, "amrtotp@example.com")
		tempToken, _ := loginChallenge(t, env, "amrtotp@example.com")

		verify := passwordlessBearer(env.Request(http.MethodPost, "/2fa/verify", map[string]any{
			"tempToken": tempToken, "totpCode": totpCode(t, secret, time.Now()),
		}), "")
		access, refresh := bearerTokens(t, env.Do(verify))
		first := assertAMR(t, access, auth.AMRPassword, auth.AMROTP)

		// One second later at least, so a refresh that re-stamped auth_time
		// would show.
		time.Sleep(1100 * time.Millisecond)
		req := env.Request(http.MethodPost, "/refresh", map[string]string{"refreshToken": refresh})
		req.Header.Set(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
		rotated, _ := bearerTokens(t, env.Do(req))
		again := assertAMR(t, rotated, auth.AMRPassword, auth.AMROTP)
		if again[auth.ClaimAuthTime] != first[auth.ClaimAuthTime] {
			t.Fatalf("refresh moved auth_time from %v to %v", first[auth.ClaimAuthTime], again[auth.ClaimAuthTime])
		}
		if again["iat"] == first["iat"] {
			t.Fatal("the refreshed token has the same iat; the check above proves nothing")
		}
	})

	t.Run("an SMS code as the second step carries amr [pwd sms]", func(t *testing.T) {
		store := phoneUserStore{MemoryUserStore: auth.NewMemoryUserStore(), phone: "+15555550143"}
		env := challengeEnv(t, mount, challengeOpts{sms: true}, auth.WithUserStore(store), auth.WithRequire2FA(true))
		env.Seed("amrsms@example.com")
		tempToken, _ := loginChallenge(t, env, "amrsms@example.com")
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/sms/send", map[string]any{
			"mode": auth.StepUpMode, "tempToken": tempToken,
		})), http.StatusOK)
		rec := env.Do(env.Request(http.MethodPost, "/sms/verify", map[string]any{
			"mode": auth.StepUpMode, "tempToken": tempToken, "code": env.Delivered.SMSCodes[0].Code,
		}))
		AssertStatus(t, rec, http.StatusOK)
		assertAMR(t, Cookie(t, rec, hostAccess).Value, auth.AMRPassword, auth.AMRSMS)
	})

	t.Run("a magic link as the second step carries amr [pwd email]", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{mail: true}, auth.WithRequire2FA(true))
		env.Seed("amrmagic@example.com")
		tempToken, _ := loginChallenge(t, env, "amrmagic@example.com")
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/magic-link/send", map[string]any{
			"mode": auth.StepUpMode, "tempToken": tempToken,
		})), http.StatusOK)
		rec := env.Do(env.Request(http.MethodPost, "/magic-link/verify", map[string]any{
			"token": env.Delivered.MagicLinks[0].Token, "mode": auth.StepUpMode, "tempToken": tempToken,
		}))
		AssertStatus(t, rec, http.StatusOK)
		assertAMR(t, Cookie(t, rec, hostAccess).Value, auth.AMRPassword, auth.AMREmail)
	})

	t.Run("a magic link on its own carries amr [email]", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{mail: true})
		env.Seed("amrlink@example.com")
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/magic-link/send", map[string]any{
			"email": "amrlink@example.com",
		})), http.StatusOK)
		rec := env.Do(env.Request(http.MethodPost, "/magic-link/verify", map[string]any{
			"token": env.Delivered.MagicLinks[0].Token,
		}))
		AssertStatus(t, rec, http.StatusOK)
		assertAMR(t, Cookie(t, rec, hostAccess).Value, auth.AMREmail)
	})

	t.Run("an OAuth sign-in carries amr [oauth]", func(t *testing.T) {
		f := newOAuthFixture(t, mount, fixtureOptions{allowed: []string{fixtureSiteURL}, provisioning: conflictPolicy()})
		location := f.begin(t, "", map[string]string{"Origin": fixtureSiteURL})
		rec := f.callback(t, "c", location.Query().Get("state"))
		AssertStatus(t, rec, http.StatusFound)
		assertAMR(t, Cookie(t, rec, hostAccess).Value, auth.AMROAuth)
	})

	t.Run("link-verify after the account's second contact carries amr [email sms]", func(t *testing.T) {
		f := newOAuthFixture(t, mount, fixtureOptions{allowed: []string{fixtureSiteURL}, provisioning: conflictPolicy(), linkSecondFactor: true})
		holder, _ := f.Seed("oauth@example.com")
		if _, err := f.users.UpdatePhoneNumber(context.Background(), holder.ID, "t1", "+390000000002"); err != nil {
			t.Fatal(err)
		}
		location := f.begin(t, "", map[string]string{"Origin": fixtureSiteURL})
		rec := f.callback(t, "c", location.Query().Get("state"))
		AssertStatus(t, rec, http.StatusFound)
		conflictURL, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		query := conflictURL.Query()
		AssertStatus(t, f.Do(csrfPair(f.Request(http.MethodPost, "/link-request", map[string]any{
			"email": query.Get("email"), "provider": query.Get("provider"),
		}))), http.StatusOK)
		token := f.lastDelivery(t).Token
		AssertStatus(t, f.Do(f.Request(http.MethodPost, "/link-verify", map[string]any{"token": token, "method": "sms"})), http.StatusForbidden)
		rec = f.Do(f.Request(http.MethodPost, "/link-verify", map[string]any{
			"token": token, "method": "sms", "code": f.Delivered.SMSCodes[0].Code, "loginAfterLinking": true,
		}))
		AssertStatus(t, rec, http.StatusOK)
		assertAMR(t, Cookie(t, rec, hostAccess).Value, auth.AMREmail, auth.AMRSMS)
	})
}
