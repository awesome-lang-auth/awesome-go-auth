package wiretest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"
)

// The session step-up on the wire: POST <prefix>/2fa/step-up re-proves a
// second factor — TOTP or SMS, the user's pick among those the session can
// use — on a session that is already open, and GET <prefix>/2fa/step-up/methods
// lists them. The claims are read straight out of the token the response
// delivered, cookie or body, because that is what a resource server reads.

// deliveredAccessToken is the access token a response delivered: the body's
// accessToken under bearer, the access cookie otherwise.
func deliveredAccessToken(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if token, _ := Body(t, rec)["accessToken"].(string); token != "" {
		return token
	}
	return Cookie(t, rec, hostAccess).Value
}

// assertMFAAt checks the access token's mfa_at: present and not before
// notBefore, or absent when notBefore is zero.
func assertMFAAt(t *testing.T, token string, notBefore time.Time) float64 {
	t.Helper()
	mfaAt, ok := accessClaims(t, token)[auth.ClaimMFAAt].(float64)
	if notBefore.IsZero() {
		if ok {
			t.Fatalf("mfa_at = %v, want none", mfaAt)
		}
		return 0
	}
	if !ok || int64(mfaAt) < notBefore.Unix() {
		t.Fatalf("mfa_at = %v (present %v), want a NumericDate not before %d", mfaAt, ok, notBefore.Unix())
	}
	return mfaAt
}

func stepUpMethods(t *testing.T, env *Env, accessToken string) []string {
	t.Helper()
	rec := env.Do(passwordlessBearer(env.Request(http.MethodGet, auth.StepUpMethodsRoute, nil), accessToken))
	AssertStatus(t, rec, http.StatusOK)
	body := Body(t, rec)
	AssertKeys(t, body, "success", "available2faMethods")
	raw, ok := body["available2faMethods"].([]any)
	if !ok {
		t.Fatalf("available2faMethods = %#v, want an array", body["available2faMethods"])
	}
	out := make([]string, 0, len(raw))
	for _, m := range raw {
		s, _ := m.(string)
		out = append(out, s)
	}
	return out
}

func stepUpBearer(env *Env, accessToken string, body map[string]any) *httptest.ResponseRecorder {
	return env.Do(passwordlessBearer(env.Request(http.MethodPost, auth.StepUpRoute, body), accessToken))
}

// totpCookieSession signs in with the password and a TOTP code in cookie mode
// and returns the response carrying the session's cookies.
func totpCookieSession(t *testing.T, env *Env, email, secret string) *httptest.ResponseRecorder {
	t.Helper()
	tempToken, _ := loginChallenge(t, env, email)
	rec := env.Do(env.Request(http.MethodPost, "/2fa/verify", map[string]any{
		"tempToken": tempToken, "totpCode": totpCode(t, secret, time.Now()),
	}))
	AssertStatus(t, rec, http.StatusOK)
	return rec
}

// totpBearerSession is the same in bearer mode, returning the access token.
func totpBearerSession(t *testing.T, env *Env, email, secret string) string {
	t.Helper()
	tempToken, _ := loginChallenge(t, env, email)
	rec := env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/verify", map[string]any{
		"tempToken": tempToken, "totpCode": totpCode(t, secret, time.Now()),
	}), ""))
	access, _ := bearerTokens(t, rec)
	return access
}

// passwordBearerSession logs in with the password alone, in bearer mode.
func passwordBearerSession(t *testing.T, env *Env, email string) (string, string) {
	t.Helper()
	return bearerTokens(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/login", credentials(email)), "")))
}

func addPhone(t *testing.T, env *Env, accessToken, phone string) {
	t.Helper()
	rec := env.Do(passwordlessBearer(env.Request(http.MethodPost, "/add-phone", map[string]string{"phoneNumber": phone}), accessToken))
	AssertStatus(t, rec, http.StatusOK)
}

func testSessionStepUp(t *testing.T, mount Mounter) {
	t.Run("TOTP in cookie mode delivers the access cookie alone", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		secret := enrolledTOTPEnv(t, env, "sucookie@example.com")
		login := totpCookieSession(t, env, "sucookie@example.com", secret)
		before := time.Now().Truncate(time.Second)

		rec := env.Do(csrfMirror(env.Request(http.MethodPost, auth.StepUpRoute, map[string]any{
			"method": "totp", "code": totpCode(t, secret, time.Now()),
		}), login))
		AssertStatus(t, rec, http.StatusOK)
		AssertKeys(t, Body(t, rec), "success")
		AssertCookieAttrs(t, Cookie(t, rec, hostAccess), accessCookieSpec())
		// The refresh token is not rotated, so its cookie is not touched.
		AssertNoCookie(t, rec, hostRefresh)
		stepped := Cookie(t, rec, hostAccess).Value
		claims := assertAMR(t, stepped, auth.AMRPassword, auth.AMROTP)
		mfaAt := assertMFAAt(t, stepped, before)
		if claims["sid"] != accessClaims(t, Cookie(t, login, hostAccess).Value)["sid"] {
			t.Fatal("the step-up token belongs to another session")
		}

		// The next refresh carries the step-up's mfa_at forward.
		refreshed := env.Do(Replay(httptest.NewRequest(http.MethodPost, env.Config.Prefix()+"/refresh", nil), login))
		AssertStatus(t, refreshed, http.StatusOK)
		if got := assertMFAAt(t, Cookie(t, refreshed, hostAccess).Value, before); got != mfaAt {
			t.Fatalf("mfa_at after refresh = %v, want the step-up's %v", got, mfaAt)
		}
	})

	t.Run("TOTP in bearer mode answers the access token in the body", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		secret := enrolledTOTPEnv(t, env, "subearer@example.com")
		access := totpBearerSession(t, env, "subearer@example.com", secret)
		if got := stepUpMethods(t, env, access); !slices.Equal(got, []string{auth.TwoFactorMethodTOTP}) {
			t.Fatalf("methods = %v, want [totp]", got)
		}
		// The totpCode spelling of /2fa/verify is accepted too.
		rec := stepUpBearer(env, access, map[string]any{"totpCode": totpCode(t, secret, time.Now())})
		AssertStatus(t, rec, http.StatusOK)
		AssertKeys(t, Body(t, rec), "success", "accessToken")
		AssertNoCookie(t, rec, hostAccess)
		AssertNoCookie(t, rec, hostRefresh)
		assertAMR(t, deliveredAccessToken(t, rec), auth.AMRPassword, auth.AMROTP)
		assertMFAAt(t, deliveredAccessToken(t, rec), time.Now().Add(-time.Minute))
	})

	t.Run("SMS: send to the bound phone, then verify", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{sms: true})
		_, seeded := env.Seed("susms@example.com")
		addPhone(t, env, seeded.AccessToken, "+390000000101")
		access, _ := passwordBearerSession(t, env, "susms@example.com")
		assertMFAAt(t, access, time.Time{})
		if got := stepUpMethods(t, env, access); !slices.Equal(got, []string{auth.TwoFactorMethodSMS}) {
			t.Fatalf("methods = %v, want [sms]", got)
		}

		send := stepUpBearer(env, access, map[string]any{"method": "sms"})
		AssertStatus(t, send, http.StatusOK)
		AssertKeys(t, Body(t, send), "success", "codeSent")
		AssertNoCookies(t, send)
		if len(env.Delivered.SMSCodes) != 1 || env.Delivered.SMSCodes[0].Phone != "+390000000101" {
			t.Fatalf("SMS deliveries = %+v, want one to the bound phone", env.Delivered.SMSCodes)
		}
		code := env.Delivered.SMSCodes[0].Code

		wrong := "000000"
		if code == wrong {
			wrong = "111111"
		}
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "sms", "code": wrong}),
			http.StatusUnauthorized, auth.HTTPErrInvalidSMSCode.Message, "")

		rec := stepUpBearer(env, access, map[string]any{"method": "sms", "code": code})
		AssertStatus(t, rec, http.StatusOK)
		AssertKeys(t, Body(t, rec), "success", "accessToken")
		stepped := deliveredAccessToken(t, rec)
		assertAMR(t, stepped, auth.AMRPassword, auth.AMRSMS)
		assertMFAAt(t, stepped, time.Now().Add(-time.Minute))
	})

	t.Run("the user picks among the factors the session can use", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{sms: true})
		user, seeded := env.Seed("suboth@example.com")
		secret := enrolTOTP(t, env, seeded.AccessToken)
		// A second factor beside the first is set past the routes, which would
		// ask for the first one (second_factor_change.go).
		if _, err := env.Auth.UpdatePhoneNumber(context.Background(), auth.AddPhoneInput{UserID: user.ID, TenantID: user.TenantID, PhoneNumber: "+390000000102"}); err != nil {
			t.Fatal(err)
		}
		access := totpBearerSession(t, env, "suboth@example.com", secret)
		if got := stepUpMethods(t, env, access); !slices.Equal(got, []string{auth.TwoFactorMethodTOTP, auth.TwoFactorMethodSMS}) {
			t.Fatalf("methods = %v, want [totp sms]", got)
		}
		AssertStatus(t, stepUpBearer(env, access, map[string]any{"method": "sms"}), http.StatusOK)
		rec := stepUpBearer(env, access, map[string]any{"method": "sms", "code": env.Delivered.SMSCodes[len(env.Delivered.SMSCodes)-1].Code})
		AssertStatus(t, rec, http.StatusOK)
		assertAMR(t, deliveredAccessToken(t, rec), auth.AMRPassword, auth.AMROTP, auth.AMRSMS)
	})

	t.Run("a stolen token cannot bring its own factor", func(t *testing.T) {
		// Opted out of the gate on changing a factor (second_factor_change.go),
		// which would refuse the changes below outright: the binding is what
		// still holds there.
		env := challengeEnv(t, mount, challengeOpts{sms: true}, auth.WithSecondFactorChangeWithoutStepUp(true))
		_, seeded := env.Seed("sustolen@example.com")
		addPhone(t, env, seeded.AccessToken, "+390000000103")
		access, _ := passwordBearerSession(t, env, "sustolen@example.com")

		// The holder of the access token changes the phone number…
		addPhone(t, env, access, "+390000000666")
		if got := stepUpMethods(t, env, access); len(got) != 0 {
			t.Fatalf("methods = %v, want none", got)
		}
		sent := len(env.Delivered.SMSCodes)
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "sms"}),
			http.StatusForbidden, auth.HTTPErrReauthenticationRequired.Message, auth.CodeReauthenticationRequired)
		if len(env.Delivered.SMSCodes) != sent {
			t.Fatal("an SMS was sent to a number the session is not bound to")
		}
		// …or enrols an authenticator of its own.
		secret := enrolTOTP(t, env, access)
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "totp", "code": totpCode(t, secret, time.Now())}),
			http.StatusForbidden, auth.HTTPErrReauthenticationRequired.Message, auth.CodeReauthenticationRequired)
	})

	t.Run("a code texted while the phone was swapped does not step up", func(t *testing.T) {
		// Opted out of the gate, as above: by default the swap is refused.
		env := challengeEnv(t, mount, challengeOpts{sms: true}, auth.WithSecondFactorChangeWithoutStepUp(true))
		user, seeded := env.Seed("suswap@example.com")
		addPhone(t, env, seeded.AccessToken, "+390000000105")
		access, _ := passwordBearerSession(t, env, "suswap@example.com")
		// The holder of the token points the phone at its own number, has the
		// public /sms/send text the account's code there, and points it back.
		addPhone(t, env, access, "+390000000666")
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/sms/send", map[string]any{"userId": user.ID, "tenantId": user.TenantID})), http.StatusOK)
		code := env.Delivered.SMSCodes[len(env.Delivered.SMSCodes)-1].Code
		addPhone(t, env, access, "+390000000105")
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "sms", "code": code}),
			http.StatusUnauthorized, auth.HTTPErrInvalidSMSCode.Message, "")
	})

	t.Run("without SMS configured, SMS answers SMS_NOT_CONFIGURED and TOTP works", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		_, seeded := env.Seed("sunosms@example.com")
		addPhone(t, env, seeded.AccessToken, "+390000000104")
		secret := enrolTOTP(t, env, seeded.AccessToken)
		access := totpBearerSession(t, env, "sunosms@example.com", secret)
		if got := stepUpMethods(t, env, access); !slices.Equal(got, []string{auth.TwoFactorMethodTOTP}) {
			t.Fatalf("methods = %v, want [totp]", got)
		}
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "sms"}),
			http.StatusInternalServerError, auth.HTTPErrSMSNotConfigured.Message, auth.CodeSMSNotConfigured)
		AssertStatus(t, stepUpBearer(env, access, map[string]any{"method": "totp", "code": totpCode(t, secret, time.Now())}), http.StatusOK)
	})

	t.Run("a cookie step-up without the CSRF header is refused", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		secret := enrolledTOTPEnv(t, env, "sucsrf@example.com")
		login := totpCookieSession(t, env, "sucsrf@example.com", secret)
		rec := env.Do(Replay(env.Request(http.MethodPost, auth.StepUpRoute, map[string]any{
			"method": "totp", "code": totpCode(t, secret, time.Now()),
		}), login))
		AssertError(t, rec, http.StatusForbidden, auth.HTTPErrCSRFInvalid.Message, auth.CodeCSRFInvalid)
	})

	t.Run("refusals", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		secret := enrolledTOTPEnv(t, env, "surefuse@example.com")
		tempToken, _ := loginChallenge(t, env, "surefuse@example.com")
		access, refresh := bearerTokens(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/verify", map[string]any{
			"tempToken": tempToken, "totpCode": totpCode(t, secret, time.Now()),
		}), "")))

		AssertError(t, stepUpBearer(env, "", map[string]any{"method": "totp", "code": "123456"}),
			http.StatusForbidden, auth.HTTPErrNoAccessToken.Message, "")
		rec := stepUpBearer(env, "garbage", map[string]any{"method": "totp", "code": "123456"})
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
			t.Fatalf("garbage token: status %d", rec.Code)
		}
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "email", "code": "123456"}),
			http.StatusBadRequest, auth.HTTPErrStepUpMethodInvalid.Message, auth.CodeStepUpMethodInvalid)
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "totp"}),
			http.StatusBadRequest, auth.HTTPErrStepUpCodeRequired.Message, auth.CodeStepUpCodeRequired)
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "sms", "code": "123456"}),
			http.StatusInternalServerError, auth.HTTPErrSMSNotConfigured.Message, auth.CodeSMSNotConfigured)

		_, plain := env.Seed("suplain@example.com")
		AssertError(t, stepUpBearer(env, plain.AccessToken, map[string]any{"method": "totp", "code": "123456"}),
			http.StatusBadRequest, auth.HTTPErrTOTPNotSetUp.Message, "")

		logout := env.Do(passwordlessBearer(env.Request(http.MethodPost, "/logout", map[string]string{"refreshToken": refresh}), access))
		AssertStatus(t, logout, http.StatusOK)
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "totp", "code": totpCode(t, secret, time.Now())}),
			http.StatusUnauthorized, auth.HTTPErrSessionRevoked.Message, auth.CodeSessionRevoked)
	})

	t.Run("the wrong code that exhausts the budget revokes the session", func(t *testing.T) {
		env := challengeEnv(t, mount, challengeOpts{})
		secret := enrolledTOTPEnv(t, env, "subudget@example.com")
		tempToken, _ := loginChallenge(t, env, "subudget@example.com")
		access, refresh := bearerTokens(t, env.Do(passwordlessBearer(env.Request(http.MethodPost, "/2fa/verify", map[string]any{
			"tempToken": tempToken, "totpCode": totpCode(t, secret, time.Now()),
		}), "")))
		wrong := wrongTOTPCode(t, secret)
		for i := 1; i < auth.StepUpFailureLimit; i++ {
			AssertError(t, stepUpBearer(env, access, map[string]any{"method": "totp", "code": wrong}),
				http.StatusUnauthorized, auth.HTTPErrInvalidTOTPCode.Message, "")
		}
		AssertError(t, stepUpBearer(env, access, map[string]any{"method": "totp", "code": wrong}),
			http.StatusUnauthorized, auth.HTTPErrSessionRevoked.Message, auth.CodeSessionRevoked)
		req := env.Request(http.MethodPost, "/refresh", map[string]string{"refreshToken": refresh})
		req.Header.Set(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
		AssertError(t, env.Do(req), http.StatusUnauthorized, auth.HTTPErrSessionRevoked.Message, auth.CodeSessionRevoked)
	})
}
