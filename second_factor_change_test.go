package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The gate on changing an account's second factor: /2fa/setup and
// /2fa/verify-setup (voluntary), /2fa/disable and /add-phone, on an account
// that already has one, need a session that presented one of the account's
// current factors within Config.SecondFactorChangeMaxAge.

func (f *stepUpFixture) checkChange(user User, accessToken string) error {
	return f.svc.CheckSecondFactorChange(context.Background(), user.ID, user.TenantID, accessToken)
}

func (f *stepUpFixture) mustStepUp(t *testing.T, accessToken, method, code string) string {
	t.Helper()
	tokens, err := f.svc.StepUp(context.Background(), accessToken, method, code)
	if err != nil {
		t.Fatalf("step-up %s: %v", method, err)
	}
	return tokens.AccessToken
}

// openSession opens a session for the user's current row with the amr given,
// as a login that proved those methods would.
func (f *stepUpFixture) openSession(t *testing.T, user User, methods ...string) string {
	t.Helper()
	row, err := f.svc.users.GetUserByID(context.Background(), user.ID, user.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	tokens, _, err := f.svc.issueSession(context.Background(), row, methods)
	if err != nil {
		t.Fatal(err)
	}
	return tokens.AccessToken
}

func wantChange(t *testing.T, got, want error) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Fatalf("CheckSecondFactorChange = %v, want nil", got)
		}
		return
	}
	if !errors.Is(got, want) {
		t.Fatalf("CheckSecondFactorChange = %v, want %v", got, want)
	}
}

func TestSecondFactorChangeFirstEnrolmentIsUnchanged(t *testing.T) {
	f := newStepUpFixture(t, true)
	user := f.register(t, "sfc-first@example.com")
	access := f.passwordSession(t, "sfc-first@example.com").AccessToken
	wantChange(t, f.checkChange(user, access), nil)

	// A phone number without SMS configured is not a factor either.
	g := newStepUpFixture(t, false)
	other := g.register(t, "sfc-first-nosms@example.com")
	g.setPhone(t, other, "+390000000201")
	wantChange(t, g.checkChange(other, g.passwordSession(t, "sfc-first-nosms@example.com").AccessToken), nil)
}

func TestSecondFactorChangeNeedsARecentBoundFactor(t *testing.T) {
	f := newStepUpFixture(t, false)
	user := f.register(t, "sfc-totp@example.com")
	secret := f.enrolTOTP(t, user)
	access := f.totpSession(t, user, secret).AccessToken

	// The login's TOTP is recent: the change may go ahead, up to the window.
	wantChange(t, f.checkChange(user, access), nil)
	f.advance(DefaultSecondFactorChangeMaxAge)
	wantChange(t, f.checkChange(user, access), nil)

	// Past it, the session can step up with the authenticator it is bound to.
	f.advance(time.Second)
	wantChange(t, f.checkChange(user, access), ErrStepUpRequired)
	stepped := f.mustStepUp(t, access, TwoFactorMethodTOTP, f.totp(t, secret))
	wantChange(t, f.checkChange(user, stepped), nil)
	// The step-up wrote the session row, so the old token passes too: the
	// gate reads the session, not the token's mfa_at.
	wantChange(t, f.checkChange(user, access), nil)
}

func TestSecondFactorChangePhoneIsAFactor(t *testing.T) {
	f := newStepUpFixture(t, true)
	user := f.register(t, "sfc-phone@example.com")
	f.setPhone(t, user, "+390000000202")
	access := f.passwordSession(t, "sfc-phone@example.com").AccessToken

	// A password session bound to the phone: step up by SMS, then change.
	wantChange(t, f.checkChange(user, access), ErrStepUpRequired)
	if err := f.svc.SendStepUpSMS(context.Background(), access); err != nil {
		t.Fatal(err)
	}
	stepped := f.mustStepUp(t, access, TwoFactorMethodSMS, f.lastSMS(t).Code)
	wantChange(t, f.checkChange(user, stepped), nil)
}

func TestSecondFactorChangeProofMustBeACurrentFactor(t *testing.T) {
	t.Run("a session opened before the factor was set", func(t *testing.T) {
		f := newStepUpFixture(t, true)
		user := f.register(t, "sfc-before@example.com")
		access := f.passwordSession(t, "sfc-before@example.com").AccessToken
		f.enrolTOTP(t, user)
		wantChange(t, f.checkChange(user, access), ErrReauthenticationRequired)
	})

	t.Run("a factor replaced since the session proved it", func(t *testing.T) {
		f := newStepUpFixture(t, false)
		user := f.register(t, "sfc-replaced@example.com")
		secret := f.enrolTOTP(t, user)
		access := f.totpSession(t, user, secret).AccessToken
		// Replaced out of band: the session's mfa_at is recent, but it proved
		// an authenticator the account no longer holds.
		f.enrolTOTP(t, user)
		wantChange(t, f.checkChange(user, access), ErrReauthenticationRequired)
	})

	t.Run("a recent second factor that is not one the session is bound to", func(t *testing.T) {
		f := newStepUpFixture(t, false)
		user := f.register(t, "sfc-email@example.com")
		secret := f.enrolTOTP(t, user)
		// A login completed by an emailed link (mode 2fa): mfa_at is now, but
		// the mailbox is not a factor the change can rest on.
		access := f.openSession(t, user, AMRPassword, AMREmail)
		wantChange(t, f.checkChange(user, access), ErrStepUpRequired)
		stepped := f.mustStepUp(t, access, TwoFactorMethodTOTP, f.totp(t, secret))
		wantChange(t, f.checkChange(user, stepped), nil)
	})

	t.Run("an SMS login cannot change the factors", func(t *testing.T) {
		f := newStepUpFixture(t, true)
		user := f.register(t, "sfc-smslogin@example.com")
		f.setPhone(t, user, "+390000000203")
		// amr ["sms"]: the phone is the session's first factor, never a second.
		access := f.openSession(t, user, AMRSMS)
		wantChange(t, f.checkChange(user, access), ErrReauthenticationRequired)
	})

	t.Run("a session that recorded no methods", func(t *testing.T) {
		f := newStepUpFixture(t, false)
		user := f.register(t, "sfc-nomethods@example.com")
		f.enrolTOTP(t, user)
		_, tokens, err := f.svc.IssueTokensForUser(context.Background(), user.ID, user.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		wantChange(t, f.checkChange(user, tokens.AccessToken), ErrReauthenticationRequired)
	})
}

func TestSecondFactorChangeTokenFailures(t *testing.T) {
	f := newStepUpFixture(t, false)
	user := f.register(t, "sfc-token@example.com")
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)

	wantChange(t, f.checkChange(user, ""), ErrReauthenticationRequired)
	wantChange(t, f.checkChange(user, "not-a-token"), ErrReauthenticationRequired)

	other := f.register(t, "sfc-token-other@example.com")
	f.enrolTOTP(t, other)
	wantChange(t, f.checkChange(other, tokens.AccessToken), ErrInvalidToken)

	if err := f.svc.Logout(context.Background(), tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	wantChange(t, f.checkChange(user, tokens.AccessToken), ErrSessionRevoked)

	if err := f.checkChange(User{ID: "nobody", TenantID: "t1"}, tokens.AccessToken); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("unknown user: %v, want ErrUserNotFound", err)
	}
}

// lookuplessSessions is a session store with no way to read a session by id.
type lookuplessSessions struct{ SessionStore }

func TestSecondFactorChangeWithoutSessionLookupIsNotSupported(t *testing.T) {
	users := NewMemoryUserStore()
	cfg := testConfig("01234567890123456789012345678901")
	svc, err := NewService(cfg, users, lookuplessSessions{NewMemorySessionStore()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user, tokens, err := svc.Register(ctx, RegisterInput{Email: "sfc-nolookup@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	// No factor yet: the gate does not need the session.
	if err := svc.CheckSecondFactorChange(ctx, user.ID, user.TenantID, tokens.AccessToken); err != nil {
		t.Fatalf("first enrolment: %v", err)
	}
	if err := users.UpdateTOTPSecret(ctx, user.ID, user.TenantID, "JBSWY3DPEHPK3PXP", true); err != nil {
		t.Fatal(err)
	}
	if err := svc.CheckSecondFactorChange(ctx, user.ID, user.TenantID, tokens.AccessToken); !errors.Is(err, ErrFeatureNotSupported) {
		t.Fatalf("no session lookup: %v, want ErrFeatureNotSupported", err)
	}
}

func TestSecondFactorChangeOptOut(t *testing.T) {
	users := NewMemoryUserStore()
	cfg := testConfig("01234567890123456789012345678901")
	cfg.AllowSecondFactorChangeWithoutStepUp = true
	svc, err := NewService(cfg, users, NewMemorySessionStore())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user, tokens, err := svc.Register(ctx, RegisterInput{Email: "sfc-optout@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := users.UpdateTOTPSecret(ctx, user.ID, user.TenantID, "JBSWY3DPEHPK3PXP", true); err != nil {
		t.Fatal(err)
	}
	if err := svc.CheckSecondFactorChange(ctx, user.ID, user.TenantID, tokens.AccessToken); err != nil {
		t.Fatalf("opted out: %v, want nil", err)
	}

	a, err := newTestAuth(WithSecret("01234567890123456789012345678901"), WithSecondFactorChangeWithoutStepUp(true))
	if err != nil {
		t.Fatal(err)
	}
	if !a.service.cfg.AllowSecondFactorChangeWithoutStepUp {
		t.Fatal("WithSecondFactorChangeWithoutStepUp(true) did not set the field")
	}
	if DefaultConfig("01234567890123456789012345678901").AllowSecondFactorChangeWithoutStepUp {
		t.Fatal("the gate must be on by default")
	}
}

func TestSecondFactorChangeMaxAge(t *testing.T) {
	f := newStepUpFixture(t, false)
	f.svc.cfg.SecondFactorChangeMaxAge = 2 * time.Minute
	user := f.register(t, "sfc-window@example.com")
	secret := f.enrolTOTP(t, user)
	access := f.totpSession(t, user, secret).AccessToken
	f.advance(2 * time.Minute)
	wantChange(t, f.checkChange(user, access), nil)
	f.advance(time.Second)
	wantChange(t, f.checkChange(user, access), ErrStepUpRequired)

	for _, d := range []time.Duration{-time.Minute, 30 * time.Second, 2 * time.Hour} {
		cfg := testConfig("01234567890123456789012345678901")
		cfg.SecondFactorChangeMaxAge = d
		if _, err := NewService(cfg, NewMemoryUserStore(), NewMemorySessionStore()); err == nil {
			t.Fatalf("NewService accepted SecondFactorChangeMaxAge %s", d)
		}
		if _, err := newTestAuth(WithSecret("01234567890123456789012345678901"), WithSecondFactorChangeMaxAge(d)); err == nil {
			t.Fatalf("New accepted WithSecondFactorChangeMaxAge(%s)", d)
		}
	}
	for _, d := range []time.Duration{0, MinSecondFactorChangeMaxAge, MaxSecondFactorChangeMaxAge} {
		cfg := testConfig("01234567890123456789012345678901")
		cfg.SecondFactorChangeMaxAge = d
		if _, err := NewService(cfg, NewMemoryUserStore(), NewMemorySessionStore()); err != nil {
			t.Fatalf("NewService refused SecondFactorChangeMaxAge %s: %v", d, err)
		}
	}
}

func TestSecondFactorChangeHTTPError(t *testing.T) {
	cases := []struct {
		err  error
		want HTTPError
	}{
		{ErrStepUpRequired, HTTPErrStepUpRequired},
		{ErrReauthenticationRequired, HTTPErrReauthenticationRequired},
		{ErrSessionRevoked, HTTPErrSessionRevoked},
		{ErrInvalidToken, HTTPErrInvalidAccessToken},
		{ErrFeatureNotSupported, HTTPErrorFor(ErrFeatureNotSupported)},
	}
	for _, c := range cases {
		if got := SecondFactorChangeHTTPError(c.err); got != c.want {
			t.Errorf("SecondFactorChangeHTTPError(%v) = %+v, want %+v", c.err, got, c.want)
		}
	}
	if HTTPErrStepUpRequired.Status != http.StatusForbidden || HTTPErrStepUpRequired.Code != "STEP_UP_REQUIRED" {
		t.Fatalf("HTTPErrStepUpRequired = %+v", HTTPErrStepUpRequired)
	}
}

func TestSecondFactorChangeRefusalReadsTheRequest(t *testing.T) {
	f := newStepUpFixture(t, false)
	a := &Auth{service: f.svc}
	user := f.register(t, "sfc-refusal@example.com")
	access := f.passwordSession(t, "sfc-refusal@example.com").AccessToken
	f.enrolTOTP(t, user)

	r := httptest.NewRequest(http.MethodPost, "/2fa/disable", nil)
	r.Header.Set("Authorization", "Bearer "+access)
	herr, refused := a.SecondFactorChangeRefusal(r, user)
	if !refused || herr != HTTPErrReauthenticationRequired {
		t.Fatalf("refusal = %+v %v, want REAUTHENTICATION_REQUIRED", herr, refused)
	}

	secret := f.enrolTOTP(t, user)
	fresh := f.totpSession(t, user, secret).AccessToken
	r.Header.Set("Authorization", "Bearer "+fresh)
	if herr, refused := a.SecondFactorChangeRefusal(r, user); refused {
		t.Fatalf("fresh session refused: %+v", herr)
	}
}
