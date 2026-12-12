package wiretest

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"
)

// Changing the account's second factor on the wire: POST <prefix>/2fa/setup
// and /2fa/verify-setup (voluntary), /2fa/disable and /add-phone, on an
// account that already has a second factor, need a session that presented one
// of the account's current factors recently. A session that can step up is
// answered 403 STEP_UP_REQUIRED and retries after POST <prefix>/2fa/step-up;
// one that cannot is answered 403 REAUTHENTICATION_REQUIRED. A first
// enrolment is unchanged, and so is everything under the opt-out.

// ownSecret is a TOTP secret the caller made up rather than took from
// /2fa/setup: the voluntary verify-setup accepts any secret with a code that
// verifies against it, so the gate has to hold there and not only at setup.
const ownSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// factorChanges sends the four changes with accessToken in bearer mode and
// returns their answers, in the order setup, verify-setup, disable, add-phone.
func factorChanges(t *testing.T, env *Env, accessToken string) []*httptest.ResponseRecorder {
	t.Helper()
	return []*httptest.ResponseRecorder{
		env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/setup", nil), accessToken)),
		env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/verify-setup", map[string]any{
			"secret": ownSecret, "token": totpCode(t, ownSecret, time.Now()),
		}), accessToken)),
		env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/disable", nil), accessToken)),
		env.Do(passwordlessBearer(env.Request(http.MethodPost, "/add-phone", map[string]string{"phoneNumber": "+390000000666"}), accessToken)),
	}
}

func assertFactorChangesRefused(t *testing.T, env *Env, accessToken string, want auth.HTTPError) {
	t.Helper()
	for i, rec := range factorChanges(t, env, accessToken) {
		route := []string{"/2fa/setup", "/2fa/verify-setup", "/2fa/disable", "/add-phone"}[i]
		t.Run(route, func(t *testing.T) {
			AssertError(t, rec, want.Status, want.Message, want.Code)
		})
	}
}

func verifySetupBearer(t *testing.T, env *Env, accessToken, secret string) *httptest.ResponseRecorder {
	t.Helper()
	return env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/verify-setup", map[string]any{
		"secret": secret, "token": totpCode(t, secret, time.Now()),
	}), accessToken))
}

func testSecondFactorChange(t *testing.T, mount Mounter) {
	t.Run("a first enrolment needs no step-up", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{sms: true})
		_, seeded := env.Seed("sfcfirst@example.com")
		AssertStatus(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/setup", nil), seeded.AccessToken)), http.StatusOK)
		AssertStatus(t, verifySetupBearer(t, env, seeded.AccessToken, ownSecret), http.StatusOK)
	})

	t.Run("a stolen token of a session with no recent factor changes nothing", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		_, seeded := env.Seed("sfcstolen@example.com")
		// The session opened before the authenticator was enrolled, so it is
		// bound to no factor and can never step up: it signs in again.
		secret := enrolTOTP(t, env, seeded.AccessToken)
		assertFactorChangesRefused(t, env, seeded.AccessToken, auth.HTTPErrReauthenticationRequired)

		// The owner's authenticator is still the account's, and no phone was set.
		tempToken, methods := loginChallenge(t, env, "sfcstolen@example.com")
		assertMethods(t, methods, auth.TwoFactorMethodTOTP)
		rec := env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/verify", map[string]any{
			"tempToken": tempToken, "totpCode": totpCode(t, secret, time.Now()),
		}), ""))
		AssertStatus(t, rec, http.StatusOK)
	})

	t.Run("a session bound to the phone steps up by SMS, then changes the factors", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{sms: true})
		_, seeded := env.Seed("sfcphone@example.com")
		addPhone(t, env, seeded.AccessToken, "+390000000301")
		access, _ := passwordBearerSession(t, env, "sfcphone@example.com")
		assertFactorChangesRefused(t, env, access, auth.HTTPErrStepUpRequired)

		// The phone was not changed: the step-up code goes to the owner's number.
		if got := stepUpMethods(t, env, access); !slices.Equal(got, []string{auth.TwoFactorMethodSMS}) {
			t.Fatalf("methods = %v, want [sms]", got)
		}
		AssertStatus(t, stepUpBearer(env, access, map[string]any{"method": "sms"}), http.StatusOK)
		last := env.Delivered.SMSCodes[len(env.Delivered.SMSCodes)-1]
		if last.Phone != "+390000000301" {
			t.Fatalf("step-up code sent to %q, want the owner's number", last.Phone)
		}
		rec := stepUpBearer(env, access, map[string]any{"method": "sms", "code": last.Code})
		AssertStatus(t, rec, http.StatusOK)
		stepped := deliveredAccessToken(t, rec)

		AssertStatus(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/setup", nil), stepped)), http.StatusOK)
		AssertStatus(t, verifySetupBearer(t, env, stepped, ownSecret), http.StatusOK)
		AssertStatus(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/add-phone", map[string]string{"phoneNumber": "+390000000302"}), stepped)), http.StatusOK)
	})

	t.Run("a session that just proved the authenticator replaces it", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		old := enrolledTOTPEnv(t, env, "sfcreplace@example.com")
		access := totpBearerSession(t, env, "sfcreplace@example.com", old)

		setup := env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/setup", nil), access))
		AssertStatus(t, setup, http.StatusOK)
		replacement, _ := Body(t, setup)["secret"].(string)
		AssertStatus(t, verifySetupBearer(t, env, access, replacement), http.StatusOK)

		// The session proved the authenticator it has just replaced, so it can
		// no longer change the factors: the new one is proven at a sign-in.
		AssertError(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/disable", nil), access)),
			http.StatusForbidden, auth.HTTPErrReauthenticationRequired.Message, auth.CodeReauthenticationRequired)
		fresh := totpBearerSession(t, env, "sfcreplace@example.com", replacement)
		AssertStatus(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/disable", nil), fresh)), http.StatusOK)
	})

	t.Run("the gate reads the access cookie too", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		secret := enrolledTOTPEnv(t, env, "sfccookie@example.com")
		login := totpCookieSession(t, env, "sfccookie@example.com", secret)
		rec := env.Do(csrfMirror(env.Request(http.MethodPost, "/2fa/verify-setup", map[string]any{
			"secret": ownSecret, "token": totpCode(t, ownSecret, time.Now()),
		}), login))
		AssertStatus(t, rec, http.StatusOK)
	})

	t.Run("opted out, the access token alone changes the factors", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{sms: true}, auth.WithSecondFactorChangeWithoutStepUp(true))
		_, seeded := env.Seed("sfcoptout@example.com")
		enrolTOTP(t, env, seeded.AccessToken)
		for i, rec := range factorChanges(t, env, seeded.AccessToken) {
			if rec.Code != http.StatusOK {
				t.Fatalf("change %d: status %d, body %s", i, rec.Code, rec.Body.String())
			}
		}
	})
}
