package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// WithEmailVerificationMode and WithSendVerificationOnRegister: the two options
// a host built on New needs to run a deployment in which a self-registered
// address is not trusted until its owner has used the link. Before them
// Config.EmailVerificationMode was reachable only through NewWithConfig, so a
// host composing Options (awesome-lambda-auth) always ran "none".

type capturedVerifications struct {
	mu   sync.Mutex
	sent []EmailVerificationDelivery
	err  error
}

func (c *capturedVerifications) send(_ context.Context, d EmailVerificationDelivery) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, d)
	return c.err
}

func (c *capturedVerifications) all() []EmailVerificationDelivery {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]EmailVerificationDelivery(nil), c.sent...)
}

func newModeAuth(t *testing.T, opts ...Option) *Auth {
	t.Helper()
	base := []Option{WithSecret(testSecret), WithBcryptCost(testBcryptCost)}
	a, err := New(append(base, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func TestWithEmailVerificationMode_SetsTheMode(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{EmailVerificationModeNone, EmailVerificationModeNone},
		{EmailVerificationModeLazy, EmailVerificationModeLazy},
		{EmailVerificationModeStrict, EmailVerificationModeStrict},
		{" Strict ", EmailVerificationModeStrict},
		{"", EmailVerificationModeNone},
	} {
		a := newModeAuth(t, WithEmailVerificationMode(tc.in))
		if got := a.Service().emailVerificationMode(); got != tc.want {
			t.Errorf("WithEmailVerificationMode(%q): effective mode %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWithEmailVerificationMode_RefusesAnUnknownMode(t *testing.T) {
	if _, err := New(WithSecret(testSecret), WithEmailVerificationMode("sometimes")); err == nil {
		t.Fatal("New accepted an unknown email verification mode")
	}
}

// The default stays "none": the behaviour of every deployment that never set
// the option, unchanged.
func TestWithEmailVerificationMode_NoneKeepsTodaysBehaviour(t *testing.T) {
	ctx := context.Background()
	a := newModeAuth(t)
	user, _, err := a.Register(ctx, RegisterInput{Email: "none@example.com", Password: "password1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !user.IsEmailVerified {
		t.Fatal("mode none: a registered address must count as verified, as before")
	}
	if _, _, err := a.Login(ctx, LoginInput{Email: "none@example.com", Password: "password1"}); err != nil {
		t.Fatalf("mode none: Login = %v, want a session", err)
	}
}

// strict: a fresh account is refused at login until the link is used.
func TestWithEmailVerificationMode_StrictRefusesAFreshLoginUntilVerified(t *testing.T) {
	ctx := context.Background()
	mail := &capturedVerifications{}
	a := newModeAuth(t,
		WithEmailVerificationMode(EmailVerificationModeStrict),
		WithEmailVerificationSender(mail.send),
		WithSendVerificationOnRegister(true),
	)
	user, tokens, err := a.Register(ctx, RegisterInput{Email: "strict@example.com", Password: "password1", LinkBase: "https://app.example/auth", Lang: "it"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if user.IsEmailVerified {
		t.Fatal("strict: a self-registered address must not count as verified")
	}
	if tokens.AccessToken != "" {
		t.Fatal("strict: Register issued a session to an unverified account")
	}
	if _, _, err := a.Login(ctx, LoginInput{Email: "strict@example.com", Password: "password1"}); !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("strict: Login before verification = %v, want ErrEmailNotVerified", err)
	}
	sent := mail.all()
	if len(sent) != 1 {
		t.Fatalf("strict with WithSendVerificationOnRegister: %d verification mails, want 1", len(sent))
	}
	if sent[0].UserID != user.ID || sent[0].Email != "strict@example.com" || sent[0].Token == "" {
		t.Fatalf("verification mail does not address the new account: %+v", sent[0])
	}
	if sent[0].LinkBase != "https://app.example/auth" || sent[0].Lang != "it" {
		t.Fatalf("verification mail lost the request's link base or language: %+v", sent[0])
	}
	if err := a.VerifyEmail(ctx, VerifyEmailInput{Token: sent[0].Token}); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	if _, tokens, err := a.Login(ctx, LoginInput{Email: "strict@example.com", Password: "password1"}); err != nil || tokens.AccessToken == "" {
		t.Fatalf("strict: Login after verification = %v, want a session", err)
	}
}

// lazy: login is allowed, and the address stays unverified until the link is
// used.
func TestWithEmailVerificationMode_LazyAllowsLoginButKeepsTheAddressUnverified(t *testing.T) {
	ctx := context.Background()
	mail := &capturedVerifications{}
	a := newModeAuth(t,
		WithEmailVerificationMode(EmailVerificationModeLazy),
		WithEmailVerificationSender(mail.send),
		WithSendVerificationOnRegister(true),
	)
	user, _, err := a.Register(ctx, RegisterInput{Email: "lazy@example.com", Password: "password1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if user.IsEmailVerified {
		t.Fatal("lazy: a self-registered address must not count as verified")
	}
	if _, _, err := a.Login(ctx, LoginInput{Email: "lazy@example.com", Password: "password1"}); err != nil {
		t.Fatalf("lazy: Login = %v, want a session", err)
	}
	stored, err := a.Service().users.GetUserByID(ctx, user.ID, user.TenantID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if stored.IsEmailVerified {
		t.Fatal("lazy: a login marked the address verified")
	}
	// The authenticated resend works under lazy and supersedes the first link.
	token, err := a.SendVerificationEmailToken(ctx, EmailVerificationInput{UserID: user.ID, TenantID: user.TenantID})
	if err != nil || token == "" {
		t.Fatalf("lazy: SendVerificationEmailToken = %q, %v", token, err)
	}
	if err := a.VerifyEmail(ctx, VerifyEmailInput{Token: token}); err != nil {
		t.Fatalf("VerifyEmail: %v", err)
	}
	stored, _ = a.Service().users.GetUserByID(ctx, user.ID, user.TenantID)
	if !stored.IsEmailVerified {
		t.Fatal("lazy: the link did not mark the address verified")
	}
	if got := len(mail.all()); got != 2 {
		t.Fatalf("lazy: %d verification mails, want 2 (registration, resend)", got)
	}
}

// The send-on-register option is off by default (the reference's register
// mails nothing), mails nothing under "none" (the address is verified already)
// and does nothing without a sender.
func TestSendVerificationOnRegister_OnlyWhenOnAndTheAddressIsUnverified(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		opts []Option
	}{
		{"option off (default)", []Option{WithEmailVerificationMode(EmailVerificationModeStrict)}},
		{"mode none", []Option{WithEmailVerificationMode(EmailVerificationModeNone), WithSendVerificationOnRegister(true)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mail := &capturedVerifications{}
			a := newModeAuth(t, append(tc.opts, WithEmailVerificationSender(mail.send))...)
			if _, _, err := a.Register(ctx, RegisterInput{Email: "quiet@example.com", Password: "password1"}); err != nil {
				t.Fatalf("Register: %v", err)
			}
			if got := len(mail.all()); got != 0 {
				t.Fatalf("%d verification mails, want none", got)
			}
		})
	}
	a := newModeAuth(t, WithEmailVerificationMode(EmailVerificationModeStrict), WithSendVerificationOnRegister(true))
	if _, _, err := a.Register(ctx, RegisterInput{Email: "nosender@example.com", Password: "password1"}); err != nil {
		t.Fatalf("Register without a sender: %v", err)
	}
}

// A failing delivery does not fail the registration: the account exists by
// then, and an error would send the client into a retry that answers 409. The
// failure is logged.
func TestSendVerificationOnRegister_DeliveryFailureKeepsTheRegistration(t *testing.T) {
	ctx := context.Background()
	mail := &capturedVerifications{err: errors.New("transport down")}
	var (
		mu     sync.Mutex
		logged []string
	)
	a := newModeAuth(t,
		WithEmailVerificationMode(EmailVerificationModeStrict),
		WithEmailVerificationSender(mail.send),
		WithSendVerificationOnRegister(true),
		WithLogger(func(format string, args ...any) {
			mu.Lock()
			defer mu.Unlock()
			logged = append(logged, format)
		}),
	)
	user, _, err := a.Register(ctx, RegisterInput{Email: "down@example.com", Password: "password1"})
	if err != nil || user.ID == "" {
		t.Fatalf("Register with a failing sender = %v, want the account created", err)
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, l := range logged {
		if l == sendVerificationOnRegisterFailedLog {
			found = true
		}
	}
	if !found {
		t.Fatalf("a failed verification mail on register was not logged: %q", logged)
	}
}
