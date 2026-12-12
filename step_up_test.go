package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

// stepUpFixture is a service with SMS configured, a settable clock and a
// record of every SMS it sent.
type stepUpFixture struct {
	svc   *Service
	users *MemoryUserStore
	clock time.Time
	mu    sync.Mutex
	sms   []SMSCodeDelivery
}

func newStepUpFixture(t *testing.T, smsConfigured bool) *stepUpFixture {
	t.Helper()
	f := &stepUpFixture{users: NewMemoryUserStore(), clock: time.Now().Truncate(time.Second)}
	cfg := testConfig("01234567890123456789012345678901")
	cfg.SendSMSCode = nil
	if smsConfigured {
		cfg.SendSMSCode = func(_ context.Context, d SMSCodeDelivery) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.sms = append(f.sms, d)
			return nil
		}
	}
	svc, err := NewService(cfg, f.users, NewMemorySessionStore())
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return f.clock }
	f.svc = svc
	return f
}

func (f *stepUpFixture) advance(d time.Duration) { f.clock = f.clock.Add(d) }

func (f *stepUpFixture) lastSMS(t *testing.T) SMSCodeDelivery {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sms) == 0 {
		t.Fatal("no SMS was sent")
	}
	return f.sms[len(f.sms)-1]
}

func (f *stepUpFixture) smsCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sms)
}

func (f *stepUpFixture) totp(t *testing.T, secret string) string {
	t.Helper()
	code, ok := generateTOTPCode(secret, f.clock.Unix()/30)
	if !ok {
		t.Fatal("generateTOTPCode failed")
	}
	return code
}

// wrongTOTP is a code that is none of the three the window accepts.
func (f *stepUpFixture) wrongTOTP(t *testing.T, secret string) string {
	t.Helper()
	valid := map[string]bool{}
	for _, d := range []int64{-1, 0, 1} {
		code, _ := generateTOTPCode(secret, f.clock.Unix()/30+d)
		valid[code] = true
	}
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if !valid[c] {
			return c
		}
	}
	t.Fatal("no wrong code found")
	return ""
}

func (f *stepUpFixture) register(t *testing.T, email string) User {
	t.Helper()
	user, _, err := f.svc.Register(context.Background(), RegisterInput{Email: email, Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func (f *stepUpFixture) enrolTOTP(t *testing.T, user User) string {
	t.Helper()
	ctx := context.Background()
	secret, err := f.svc.SetupTOTP(ctx, user.ID, user.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.VerifyTOTPSetup(ctx, user.ID, user.TenantID, secret, f.totp(t, secret)); err != nil {
		t.Fatal(err)
	}
	return secret
}

func (f *stepUpFixture) setPhone(t *testing.T, user User, phone string) {
	t.Helper()
	if _, err := f.svc.UpdatePhoneNumber(context.Background(), AddPhoneInput{UserID: user.ID, TenantID: user.TenantID, PhoneNumber: phone}); err != nil {
		t.Fatal(err)
	}
}

// passwordSession opens a password-only session (amr ["pwd"]) for an account
// with no factor that gates the login.
func (f *stepUpFixture) passwordSession(t *testing.T, email string) AuthTokens {
	t.Helper()
	_, tokens, err := f.svc.Login(context.Background(), LoginInput{Email: email, Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

// totpSession completes the password-and-TOTP challenge (amr ["pwd","otp"]).
func (f *stepUpFixture) totpSession(t *testing.T, user User, secret string) AuthTokens {
	t.Helper()
	subject := challengeSubject(t, f.svc, user)
	_, tokens, err := f.svc.CompleteTOTPChallenge(context.Background(), subject, f.totp(t, secret))
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

func claimUnix(t *testing.T, token, name string) (int64, bool) {
	t.Helper()
	v, ok := amrPayload(t, token)[name].(float64)
	return int64(v), ok
}

// A password-and-TOTP login records the second factor as mfa_at at the
// opening, and a refresh carries it forward unchanged.
func TestStepUp_LoginRecordsMFAAt(t *testing.T) {
	f := newStepUpFixture(t, false)
	user := f.register(t, "mfa-login@example.com")
	plain := f.passwordSession(t, "mfa-login@example.com")
	if _, ok := claimUnix(t, plain.AccessToken, ClaimMFAAt); ok {
		t.Fatal("a password-only session carries mfa_at")
	}
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)
	mfaAt, ok := claimUnix(t, tokens.AccessToken, ClaimMFAAt)
	if !ok || mfaAt != f.clock.Unix() {
		t.Fatalf("mfa_at = %v (%v), want the opening %v", mfaAt, ok, f.clock.Unix())
	}
	if _, ok := amrPayload(t, tokens.RefreshToken)[ClaimMFAAt]; ok {
		t.Fatal("the refresh token carries mfa_at")
	}
	f.advance(time.Minute)
	refreshed, err := f.svc.Refresh(context.Background(), tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := claimUnix(t, refreshed.AccessToken, ClaimMFAAt); got != mfaAt {
		t.Fatalf("refresh moved mfa_at from %d to %d", mfaAt, got)
	}
	principal, err := f.svc.VerifyAccess(context.Background(), refreshed.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if principal.MFAAt.Unix() != mfaAt || !principal.HasSecondFactor() {
		t.Fatalf("principal MFAAt = %v, HasSecondFactor = %v", principal.MFAAt, principal.HasSecondFactor())
	}
}

// The TOTP step-up: mfa_at moves to now, amr gains otp, only an access token
// is minted, for the same session, and the next refresh carries it.
func TestStepUp_TOTP(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, true)
	user := f.register(t, "step-totp@example.com")
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)
	opened, _ := claimUnix(t, tokens.AccessToken, ClaimMFAAt)

	methods, err := f.svc.StepUpMethods(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(methods, []string{TwoFactorMethodTOTP}) {
		t.Fatalf("methods = %v, want [totp] (no phone)", methods)
	}

	f.advance(10 * time.Minute)
	out, err := f.svc.StepUp(ctx, tokens.AccessToken, "TOTP", f.totp(t, secret))
	if err != nil {
		t.Fatal(err)
	}
	if out.RefreshToken != "" {
		t.Fatal("the step-up minted a refresh token")
	}
	mfaAt, _ := claimUnix(t, out.AccessToken, ClaimMFAAt)
	if mfaAt != f.clock.Unix() || mfaAt == opened {
		t.Fatalf("mfa_at = %d, want now %d", mfaAt, f.clock.Unix())
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMRPassword, AMROTP}) {
		t.Fatalf("amr = %v, want [pwd otp]", got)
	}
	if amrPayload(t, out.AccessToken)["sid"] != amrPayload(t, tokens.AccessToken)["sid"] {
		t.Fatal("the step-up token belongs to another session")
	}
	authTime, _ := claimUnix(t, out.AccessToken, ClaimAuthTime)
	if was, _ := claimUnix(t, tokens.AccessToken, ClaimAuthTime); authTime != was {
		t.Fatalf("the step-up moved auth_time from %d to %d", was, authTime)
	}
	f.advance(time.Minute)
	refreshed, err := f.svc.Refresh(ctx, tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := claimUnix(t, refreshed.AccessToken, ClaimMFAAt); got != mfaAt {
		t.Fatalf("mfa_at after refresh = %d, want the step-up's %d", got, mfaAt)
	}
}

// A password-only session gains the factor, and with it HasSecondFactor.
func TestStepUp_PasswordSessionGainsTheFactor(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, true)
	user := f.register(t, "step-pwd@example.com")
	f.setPhone(t, user, "+390000000001")
	tokens := f.passwordSession(t, "step-pwd@example.com")

	methods, err := f.svc.StepUpMethods(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(methods, []string{TwoFactorMethodSMS}) {
		t.Fatalf("methods = %v, want [sms]", methods)
	}
	if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); err != nil {
		t.Fatal(err)
	}
	sent := f.lastSMS(t)
	if sent.Phone != "+390000000001" || sent.UserID != user.ID {
		t.Fatalf("SMS went to %+v", sent)
	}
	wrong := "000000"
	if sent.Code == wrong {
		wrong = "111111"
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, wrong); !errors.Is(err, errStepUpSMSCode) {
		t.Fatalf("wrong SMS code: %v, want errStepUpSMSCode", err)
	}
	out, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, sent.Code)
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMRPassword, AMRSMS}) {
		t.Fatalf("amr = %v, want [pwd sms]", got)
	}
	principal, err := f.svc.VerifyAccess(ctx, out.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !principal.HasSecondFactor() || principal.MFAAt.Unix() != f.clock.Unix() {
		t.Fatalf("principal = %v / %v, want a second factor now", principal.AuthMethods, principal.MFAAt)
	}
	// The code is spent.
	if _, err := f.svc.StepUp(ctx, out.AccessToken, TwoFactorMethodSMS, sent.Code); !errors.Is(err, errStepUpSMSCode) {
		t.Fatalf("a spent SMS code: %v, want errStepUpSMSCode", err)
	}
}

// The user picks the factor: with both active, both are listed and either
// steps up.
func TestStepUp_UserPicksTheFactor(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, true)
	user := f.register(t, "step-both@example.com")
	f.setPhone(t, user, "+390000000002")
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)
	methods, err := f.svc.StepUpMethods(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(methods, []string{TwoFactorMethodTOTP, TwoFactorMethodSMS}) {
		t.Fatalf("methods = %v, want [totp sms]", methods)
	}
	if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, f.lastSMS(t).Code)
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMRPassword, AMROTP, AMRSMS}) {
		t.Fatalf("amr = %v, want [pwd otp sms]", got)
	}
	f.advance(time.Minute)
	out, err = f.svc.StepUp(ctx, out.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret))
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMRPassword, AMROTP, AMRSMS}) {
		t.Fatalf("amr = %v, want it unchanged", got)
	}
	if got, _ := claimUnix(t, out.AccessToken, ClaimMFAAt); got != f.clock.Unix() {
		t.Fatalf("mfa_at = %d, want now", got)
	}
}

// The binding: a factor set after the session opened — what a stolen access
// token can do through /2fa/setup or /add-phone — is refused before any code
// is checked or any SMS sent, and a fresh sign-in can use it.
func TestStepUp_BindingRefusesAFactorSetSince(t *testing.T) {
	ctx := context.Background()

	t.Run("a TOTP secret enrolled after the session opened", func(t *testing.T) {
		f := newStepUpFixture(t, false)
		user := f.register(t, "bind-first@example.com")
		tokens := f.passwordSession(t, "bind-first@example.com")
		secret := f.enrolTOTP(t, user)
		if methods, _ := f.svc.StepUpMethods(ctx, tokens.AccessToken); len(methods) != 0 {
			t.Fatalf("methods = %v, want none", methods)
		}
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); !errors.Is(err, ErrReauthenticationRequired) {
			t.Fatalf("StepUp = %v, want ErrReauthenticationRequired", err)
		}
		// A fresh sign-in is bound to it.
		fresh := f.totpSession(t, user, secret)
		f.advance(time.Minute)
		if _, err := f.svc.StepUp(ctx, fresh.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); err != nil {
			t.Fatalf("fresh session: %v", err)
		}
	})

	t.Run("a TOTP secret replaced after the session opened", func(t *testing.T) {
		f := newStepUpFixture(t, false)
		user := f.register(t, "bind-swap@example.com")
		f.enrolTOTP(t, user)
		tokens := f.totpSession(t, user, f.users.byID[user.ID].TOTPSecret)
		if err := f.svc.DisableTOTP(ctx, user.ID, user.TenantID); err != nil {
			t.Fatal(err)
		}
		secret := f.enrolTOTP(t, user)
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); !errors.Is(err, ErrReauthenticationRequired) {
			t.Fatalf("StepUp = %v, want ErrReauthenticationRequired", err)
		}
	})

	t.Run("a phone number changed after the session opened", func(t *testing.T) {
		f := newStepUpFixture(t, true)
		user := f.register(t, "bind-phone@example.com")
		f.setPhone(t, user, "+390000000003")
		tokens := f.passwordSession(t, "bind-phone@example.com")
		f.setPhone(t, user, "+390000000666")
		if methods, _ := f.svc.StepUpMethods(ctx, tokens.AccessToken); len(methods) != 0 {
			t.Fatalf("methods = %v, want none", methods)
		}
		if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); !errors.Is(err, ErrReauthenticationRequired) {
			t.Fatalf("SendStepUpSMS = %v, want ErrReauthenticationRequired", err)
		}
		if f.smsCount() != 0 {
			t.Fatal("an SMS was sent to a number the session is not bound to")
		}
		// A code obtained some other way is refused too, and costs nothing.
		code, err := f.svc.SendSMSCode(ctx, SMSCodeSendInput{UserID: user.ID, TenantID: user.TenantID})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, code); !errors.Is(err, ErrReauthenticationRequired) {
			t.Fatalf("StepUp = %v, want ErrReauthenticationRequired", err)
		}
		if s, _ := f.svc.sessions.(*MemorySessionStore).GetSessionByID(ctx, sessionIDOf(t, tokens.AccessToken)); s.StepUpAttempts != 0 {
			t.Fatalf("a refused factor counted %d attempts", s.StepUpAttempts)
		}
		// Back to the bound number, the session can step up again.
		f.setPhone(t, user, "+390000000003")
		if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a phone number added after the session opened", func(t *testing.T) {
		f := newStepUpFixture(t, true)
		user := f.register(t, "bind-addphone@example.com")
		tokens := f.passwordSession(t, "bind-addphone@example.com")
		f.setPhone(t, user, "+390000000004")
		if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); !errors.Is(err, ErrReauthenticationRequired) {
			t.Fatalf("SendStepUpSMS = %v, want ErrReauthenticationRequired", err)
		}
		fresh := f.passwordSession(t, "bind-addphone@example.com")
		if err := f.svc.SendStepUpSMS(ctx, fresh.AccessToken); err != nil {
			t.Fatalf("fresh session: %v", err)
		}
	})

	t.Run("a session IssueTokensForUser opened records no binding", func(t *testing.T) {
		f := newStepUpFixture(t, true)
		user := f.register(t, "bind-trust@example.com")
		f.setPhone(t, user, "+390000000005")
		secret := f.enrolTOTP(t, user)
		_, tokens, err := f.svc.IssueTokensForUser(ctx, user.ID, user.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		if methods, _ := f.svc.StepUpMethods(ctx, tokens.AccessToken); len(methods) != 0 {
			t.Fatalf("methods = %v, want none", methods)
		}
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); !errors.Is(err, ErrReauthenticationRequired) {
			t.Fatalf("StepUp = %v, want ErrReauthenticationRequired", err)
		}
	})
}

// A session's first factor is not its own second: an SMS login cannot step up
// with SMS, which would only prove the same phone again.
func TestStepUp_FirstFactorIsNotASecond(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, true)
	user := f.register(t, "first-sms@example.com")
	f.setPhone(t, user, "+390000000006")
	secret := f.enrolTOTP(t, user)
	code, err := f.svc.SendSMSCode(ctx, SMSCodeSendInput{UserID: user.ID, TenantID: user.TenantID})
	if err != nil {
		t.Fatal(err)
	}
	_, tokens, err := f.svc.VerifySMSCode(ctx, SMSCodeVerifyInput{UserID: user.ID, TenantID: user.TenantID, Code: code})
	if err != nil {
		t.Fatal(err)
	}
	methods, err := f.svc.StepUpMethods(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(methods, []string{TwoFactorMethodTOTP}) {
		t.Fatalf("methods = %v, want [totp]", methods)
	}
	if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); !errors.Is(err, ErrReauthenticationRequired) {
		t.Fatalf("SendStepUpSMS = %v, want ErrReauthenticationRequired", err)
	}
	out, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret))
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMRSMS, AMROTP}) {
		t.Fatalf("amr = %v, want [sms otp]", got)
	}
}

func sessionIDOf(t *testing.T, accessToken string) string {
	t.Helper()
	sid, _ := amrPayload(t, accessToken)["sid"].(string)
	return sid
}

// The budget: every attempt counts before its code is checked, an accepted
// code resets the count, and the wrong code that reaches the limit revokes the
// session — refresh token included.
func TestStepUp_AttemptBudget(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, true)
	user := f.register(t, "budget@example.com")
	f.setPhone(t, user, "+390000000007")
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)
	wrong := f.wrongTOTP(t, secret)

	for i := 1; i < StepUpFailureLimit; i++ {
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, wrong); !errors.Is(err, ErrInvalidCode) || errors.Is(err, errStepUpSMSCode) {
			t.Fatalf("wrong code %d: %v, want ErrInvalidCode", i, err)
		}
	}
	// A right code resets the count.
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); err != nil {
		t.Fatalf("right code after %d wrong: %v", StepUpFailureLimit-1, err)
	}
	// TOTP and SMS share the budget.
	for i := 1; i < StepUpFailureLimit; i++ {
		method, code := TwoFactorMethodTOTP, wrong
		if i%2 == 0 {
			method, code = TwoFactorMethodSMS, "000000"
		}
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, method, code); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("wrong code %d: %v, want ErrInvalidCode", i, err)
		}
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, wrong); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("wrong code %d: %v, want ErrSessionRevoked", StepUpFailureLimit, err)
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("a right code after the budget: %v, want ErrSessionRevoked", err)
	}
	if _, err := f.svc.Refresh(ctx, tokens.RefreshToken); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("refresh after the budget: %v, want ErrSessionRevoked", err)
	}
	// SMS sends never counted.
	if f.smsCount() != 0 {
		t.Fatalf("%d SMS sent, want none", f.smsCount())
	}
}

// Sending SMS codes does not spend the budget.
func TestStepUp_SMSSendsDoNotCount(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, true)
	user := f.register(t, "sends@example.com")
	f.setPhone(t, user, "+390000000008")
	tokens := f.passwordSession(t, "sends@example.com")
	for i := 0; i < StepUpFailureLimit+2; i++ {
		if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, f.lastSMS(t).Code); err != nil {
		t.Fatalf("step-up after %d sends: %v", StepUpFailureLimit+2, err)
	}
}

// Without SMS configured, SMS answers SMS_NOT_CONFIGURED and TOTP still works.
func TestStepUp_SMSNotConfigured(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, false)
	user := f.register(t, "nosms@example.com")
	f.setPhone(t, user, "+390000000009")
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)
	if methods, _ := f.svc.StepUpMethods(ctx, tokens.AccessToken); !slices.Equal(methods, []string{TwoFactorMethodTOTP}) {
		t.Fatalf("methods = %v, want [totp]", methods)
	}
	if err := f.svc.SendStepUpSMS(ctx, tokens.AccessToken); !errors.Is(err, ErrSMSNotConfigured) {
		t.Fatalf("SendStepUpSMS = %v, want ErrSMSNotConfigured", err)
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, "123456"); !errors.Is(err, ErrSMSNotConfigured) {
		t.Fatalf("StepUp sms = %v, want ErrSMSNotConfigured", err)
	}
	if got := StepUpHTTPError(ErrSMSNotConfigured); got.Code != CodeSMSNotConfigured {
		t.Fatalf("mapped to %+v", got)
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); err != nil {
		t.Fatalf("TOTP: %v", err)
	}
}

// Refusals that are not about the factor.
func TestStepUp_Refusals(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, true)
	user := f.register(t, "refuse@example.com")
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)
	code := f.totp(t, secret)

	if _, err := f.svc.StepUp(ctx, tokens.RefreshToken, TwoFactorMethodTOTP, code); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("a refresh token: %v, want ErrInvalidToken", err)
	}
	if _, err := f.svc.StepUp(ctx, "garbage", TwoFactorMethodTOTP, code); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("garbage: %v, want ErrInvalidToken", err)
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, "email", code); !errors.Is(err, errStepUpMethod) {
		t.Fatalf("unknown method: %v, want errStepUpMethod", err)
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, "  "); !errors.Is(err, errStepUpCodeRequired) {
		t.Fatalf("no code: %v, want errStepUpCodeRequired", err)
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, "123456"); !errors.Is(err, errStepUpPhoneNotSet) {
		t.Fatalf("sms without a phone: %v, want errStepUpPhoneNotSet", err)
	}
	if err := f.svc.Logout(ctx, tokens.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, code); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("a logged-out session: %v, want ErrSessionRevoked", err)
	}
	if _, err := f.svc.StepUpMethods(ctx, tokens.AccessToken); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("methods of a logged-out session: %v, want ErrSessionRevoked", err)
	}
	s, _ := f.svc.sessions.(*MemorySessionStore).GetSessionByID(ctx, sessionIDOf(t, tokens.AccessToken))
	if s.RevokedAt == nil || s.MFAAt == nil {
		t.Fatal("the refused step-up changed the session")
	}

	// TOTP not enrolled.
	f.register(t, "refuse-plain@example.com")
	plain := f.passwordSession(t, "refuse-plain@example.com")
	if _, err := f.svc.StepUp(ctx, plain.AccessToken, TwoFactorMethodTOTP, code); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("no TOTP: %v, want ErrInvalidCredentials", err)
	}

	// An expired session.
	fresh := f.totpSession(t, user, secret)
	f.advance(f.svc.cfg.RefreshTokenTTL + time.Hour)
	if _, err := f.svc.StepUpMethods(ctx, fresh.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("an expired session: %v, want ErrInvalidToken", err)
	}
}

// noStepUpSessions hides the seam.
type noStepUpSessions struct{ SessionStore }

func (s noStepUpSessions) GetSessionByID(ctx context.Context, id string) (Session, error) {
	return s.SessionStore.(SessionLookupStore).GetSessionByID(ctx, id)
}

// A session store without SessionAuthenticationStore answers 501.
func TestStepUp_WithoutTheSeam(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig("01234567890123456789012345678901")
	svc, err := NewService(cfg, NewMemoryUserStore(), noStepUpSessions{NewMemorySessionStore()})
	if err != nil {
		t.Fatal(err)
	}
	_, tokens, err := svc.Register(ctx, RegisterInput{Email: "seam@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, "123456"); !errors.Is(err, ErrFeatureNotSupported) {
		t.Fatalf("StepUp = %v, want ErrFeatureNotSupported", err)
	}
	if _, err := svc.StepUpMethods(ctx, tokens.AccessToken); !errors.Is(err, ErrFeatureNotSupported) {
		t.Fatalf("StepUpMethods = %v, want ErrFeatureNotSupported", err)
	}
	if got := StepUpHTTPError(ErrFeatureNotSupported); got.Status != http.StatusNotImplemented {
		t.Fatalf("mapped to %+v, want 501", got)
	}
}

// interleavingSessions runs hook once, from inside the step-up's first write,
// so a concurrent refresh or logout lands between its read and its writes.
type interleavingSessions struct {
	*MemorySessionStore
	hook func()
}

func (s *interleavingSessions) RecordStepUpAttempt(ctx context.Context, id string, limit int, at time.Time) (Session, error) {
	if s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
	return s.MemorySessionStore.RecordStepUpAttempt(ctx, id, limit, at)
}

// refreshInterleaving runs hook once, between Refresh's read of the row and
// its write-back.
type refreshInterleaving struct {
	*MemorySessionStore
	hook func()
}

func (s *refreshInterleaving) GetSessionByRefreshTokenHash(ctx context.Context, hash string) (Session, error) {
	session, err := s.MemorySessionStore.GetSessionByRefreshTokenHash(ctx, hash)
	if s.hook != nil {
		hook := s.hook
		s.hook = nil
		hook()
	}
	return session, err
}

// The step-up writes through the seam and never back over the row it read,
// and a refresh's write-back never undoes a step-up.
func TestStepUp_NeverUndoesAConcurrentWrite(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, sessions SessionStore) (*stepUpFixture, string, AuthTokens) {
		f := &stepUpFixture{users: NewMemoryUserStore(), clock: time.Now().Truncate(time.Second)}
		cfg := testConfig("01234567890123456789012345678901")
		svc, err := NewService(cfg, f.users, sessions)
		if err != nil {
			t.Fatal(err)
		}
		svc.now = func() time.Time { return f.clock }
		f.svc = svc
		user := f.register(t, "race@example.com")
		secret := f.enrolTOTP(t, user)
		return f, secret, f.totpSession(t, user, secret)
	}

	t.Run("a refresh between the read and the write stays rotated", func(t *testing.T) {
		store := &interleavingSessions{MemorySessionStore: NewMemorySessionStore()}
		f, secret, tokens := setup(t, store)
		var rotated AuthTokens
		store.hook = func() {
			var err error
			if rotated, err = f.svc.Refresh(ctx, tokens.RefreshToken); err != nil {
				t.Errorf("interleaved refresh: %v", err)
			}
		}
		f.advance(time.Minute)
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Refresh(ctx, tokens.RefreshToken); err == nil {
			t.Fatal("the rotated-out refresh token works again after the step-up")
		}
		again, err := f.svc.Refresh(ctx, rotated.RefreshToken)
		if err != nil {
			t.Fatalf("the rotated refresh token: %v", err)
		}
		if got, _ := claimUnix(t, again.AccessToken, ClaimMFAAt); got != f.clock.Unix() {
			t.Fatalf("mfa_at = %d, want the step-up's %d", got, f.clock.Unix())
		}
	})

	t.Run("a logout between the read and the write stays revoked", func(t *testing.T) {
		store := &interleavingSessions{MemorySessionStore: NewMemorySessionStore()}
		f, secret, tokens := setup(t, store)
		store.hook = func() {
			if err := f.svc.Logout(ctx, tokens.RefreshToken); err != nil {
				t.Errorf("interleaved logout: %v", err)
			}
		}
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); !errors.Is(err, ErrSessionRevoked) {
			t.Fatalf("StepUp = %v, want ErrSessionRevoked", err)
		}
		s, _ := store.GetSessionByID(ctx, sessionIDOf(t, tokens.AccessToken))
		if s.RevokedAt == nil {
			t.Fatal("the step-up resurrected a logged-out session")
		}
	})

	t.Run("a step-up between a refresh's read and its write is kept", func(t *testing.T) {
		store := &refreshInterleaving{MemorySessionStore: NewMemorySessionStore()}
		f, secret, tokens := setup(t, store)
		f.advance(time.Minute)
		store.hook = func() {
			if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodTOTP, f.totp(t, secret)); err != nil {
				t.Errorf("interleaved step-up: %v", err)
			}
		}
		rotated, err := f.svc.Refresh(ctx, tokens.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := store.GetSessionByID(ctx, sessionIDOf(t, tokens.AccessToken))
		if s.MFAAt == nil || s.MFAAt.Unix() != f.clock.Unix() {
			t.Fatalf("the refresh's write-back undid the step-up: MFAAt = %v", s.MFAAt)
		}
		next, err := f.svc.Refresh(ctx, rotated.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := claimUnix(t, next.AccessToken, ClaimMFAAt); got != f.clock.Unix() {
			t.Fatalf("mfa_at = %d, want the step-up's", got)
		}
	})
}

// MemorySessionStore's seam: missing, revoked, and nothing but its own fields.
func TestMemorySessionStore_SessionAuthenticationStore(t *testing.T) {
	ctx := context.Background()
	store := NewMemorySessionStore()
	var _ SessionAuthenticationStore = store
	now := time.Now()
	if _, err := store.RecordSecondFactor(ctx, "missing", nil, now); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := store.RecordStepUpAttempt(ctx, "missing", 5, now); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := store.CreateSession(ctx, Session{ID: "s1", UserID: "u1", RefreshTokenHash: "h1", AuthMethods: []string{AMRPassword}, TOTPBinding: "b", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	got, err := store.RecordStepUpAttempt(ctx, "s1", 1, now)
	if err != nil || got.StepUpAttempts != 1 || got.RevokedAt != nil {
		t.Fatalf("first attempt: %+v, %v", got, err)
	}
	methods := []string{AMRPassword, AMROTP}
	got, err = store.RecordSecondFactor(ctx, "s1", methods, now)
	if err != nil || got.StepUpAttempts != 0 || got.MFAAt == nil || !slices.Equal(got.AuthMethods, methods) {
		t.Fatalf("RecordSecondFactor: %+v, %v", got, err)
	}
	methods[1] = "tampered"
	if s, _ := store.GetSessionByID(ctx, "s1"); s.AuthMethods[1] != AMROTP || s.RefreshTokenHash != "h1" || s.TOTPBinding != "b" {
		t.Fatalf("stored = %+v", s)
	}
	if _, err := store.RecordStepUpAttempt(ctx, "s1", 1, now); err != nil {
		t.Fatal(err)
	}
	got, err = store.RecordStepUpAttempt(ctx, "s1", 1, now)
	if err != nil || got.RevokedAt == nil {
		t.Fatalf("past the limit: %+v, %v", got, err)
	}
	if _, err := store.RecordSecondFactor(ctx, "s1", nil, now); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := store.RecordStepUpAttempt(ctx, "s1", 1, now); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("revoked: %v", err)
	}
}

// No hook, in any spelling, puts mfa_at on a token; the principal reads it
// from the session's claim alone.
func TestStepUp_MFAAtIsReserved(t *testing.T) {
	ctx := context.Background()
	f := newStepUpFixture(t, false)
	f.svc.cfg.BuildTokenClaims = func(context.Context, User) (map[string]any, error) {
		return map[string]any{"mfa_at": 1, "MFA_AT": 2, "Mfa_At": 3, "plan": "pro"}, nil
	}
	f.register(t, "hook@example.com")
	tokens := f.passwordSession(t, "hook@example.com")
	claims := amrPayload(t, tokens.AccessToken)
	for _, name := range []string{"mfa_at", "MFA_AT", "Mfa_At"} {
		if _, ok := claims[name]; ok {
			t.Errorf("%s survived on the access token", name)
		}
	}
	if claims["plan"] != "pro" {
		t.Fatal("the hook's own claim was dropped")
	}
	principal, err := f.svc.VerifyAccess(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !principal.MFAAt.IsZero() {
		t.Fatalf("principal MFAAt = %v, want zero", principal.MFAAt)
	}
	if u := UserFromRS256Claims(map[string]any{ClaimMFAAt: float64(1700000000)}); u.MFAAt.Unix() != 1700000000 {
		t.Fatalf("UserFromRS256Claims MFAAt = %v", u.MFAAt)
	}
	if u := UserFromRS256Claims(map[string]any{ClaimMFAAt: "1700000000"}); !u.MFAAt.IsZero() {
		t.Fatalf("a mistyped mfa_at was read: %v", u.MFAAt)
	}
	claimsOut := map[string]any{"amr": 1, "AUTH_TIME": 2, "mfa_AT": 3, "sub": "x"}
	deleteAuthContextClaims(claimsOut)
	if len(claimsOut) != 1 {
		t.Fatalf("deleteAuthContextClaims left %v", claimsOut)
	}
}

// The request shapes and the error envelope.
func TestStepUp_RequestAndErrors(t *testing.T) {
	for _, tc := range []struct {
		req          StepUpRequest
		method, code string
		sends        bool
	}{
		{StepUpRequest{Method: "totp", Code: "1"}, "totp", "1", false},
		{StepUpRequest{TOTPCode: " 2 "}, "totp", "2", false},
		{StepUpRequest{Method: "TOTP", TOTPCode: "3"}, "totp", "3", false},
		{StepUpRequest{Method: " SMS "}, "sms", "", true},
		{StepUpRequest{Method: "sms", Code: "4"}, "sms", "4", false},
		{StepUpRequest{Method: "sms", TOTPCode: "5"}, "sms", "", true},
		{StepUpRequest{}, "", "", false},
	} {
		method, code := tc.req.Resolve()
		if method != tc.method || code != tc.code || tc.req.SendsSMS() != tc.sends {
			t.Errorf("%+v resolves to (%q, %q, sends %v)", tc.req, method, code, tc.req.SendsSMS())
		}
	}
	for _, tc := range []struct {
		err  error
		want HTTPError
	}{
		{ErrReauthenticationRequired, HTTPErrReauthenticationRequired},
		{ErrSessionRevoked, HTTPErrSessionRevoked},
		{ErrInvalidToken, HTTPErrInvalidAccessToken},
		{errStepUpMethod, HTTPErrStepUpMethodInvalid},
		{errStepUpCodeRequired, HTTPErrStepUpCodeRequired},
		{errStepUpSMSCode, HTTPErrInvalidSMSCode},
		{ErrInvalidCode, HTTPErrInvalidTOTPCode},
		{errStepUpPhoneNotSet, HTTPErrPhoneNotSet},
		{ErrInvalidCredentials, HTTPErrTOTPNotSetUp},
		{ErrUserNotFound, HTTPErrUserNotFound},
		{ErrSMSNotConfigured, HTTPErrSMSNotConfigured},
		{ErrFeatureNotSupported, HTTPErrNotImplemented},
		{errors.New("boom"), HTTPErrInternal},
	} {
		if got := StepUpHTTPError(tc.err); got != tc.want {
			t.Errorf("StepUpHTTPError(%v) = %+v, want %+v", tc.err, got, tc.want)
		}
	}
	if HTTPErrReauthenticationRequired.Status != http.StatusForbidden {
		t.Fatal("REAUTHENTICATION_REQUIRED is not a 403")
	}
}

// The step-up's SMS code is its own: scoped to the session that asked for it.
// Without that, the binding checked only the number at verify time, and a
// stolen token could point the phone at its own number, have the public
// /sms/send text the account's code there, point the phone back and step up.
func TestStepUp_SMSCodeIsScopedToTheSession(t *testing.T) {
	ctx := context.Background()

	t.Run("a code sent to another number while the phone was swapped", func(t *testing.T) {
		f := newStepUpFixture(t, true)
		user := f.register(t, "swap-back@example.com")
		f.setPhone(t, user, "+390000000201")
		tokens := f.passwordSession(t, "swap-back@example.com")
		f.setPhone(t, user, "+390000000666")
		code, err := f.svc.SendSMSCode(ctx, SMSCodeSendInput{UserID: user.ID, TenantID: user.TenantID})
		if err != nil {
			t.Fatal(err)
		}
		if f.lastSMS(t).Phone != "+390000000666" {
			t.Fatal("the setup did not text the swapped-in number")
		}
		f.setPhone(t, user, "+390000000201")
		if _, err := f.svc.StepUp(ctx, tokens.AccessToken, TwoFactorMethodSMS, code); !errors.Is(err, errStepUpSMSCode) {
			t.Fatalf("StepUp with a /sms/send code = %v, want errStepUpSMSCode", err)
		}
	})

	t.Run("a step-up code does not log in, and is not another session's", func(t *testing.T) {
		f := newStepUpFixture(t, true)
		user := f.register(t, "scoped@example.com")
		f.setPhone(t, user, "+390000000202")
		first := f.passwordSession(t, "scoped@example.com")
		second := f.passwordSession(t, "scoped@example.com")
		if err := f.svc.SendStepUpSMS(ctx, first.AccessToken); err != nil {
			t.Fatal(err)
		}
		code := f.lastSMS(t).Code
		if _, _, err := f.svc.VerifySMSCode(ctx, SMSCodeVerifyInput{UserID: user.ID, TenantID: user.TenantID, Code: code}); err == nil {
			t.Fatal("a step-up code opened a session on /sms/verify")
		}
		if _, err := f.svc.StepUp(ctx, second.AccessToken, TwoFactorMethodSMS, code); !errors.Is(err, errStepUpSMSCode) {
			t.Fatalf("another session's step-up code = %v, want errStepUpSMSCode", err)
		}
		if _, err := f.svc.StepUp(ctx, first.AccessToken, TwoFactorMethodSMS, code); err != nil {
			t.Fatalf("the session's own code: %v", err)
		}
	})
}
