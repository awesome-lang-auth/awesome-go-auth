package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Tests for Config.LinkSecondFactor: on the conflict path of link-verify, an
// account that has a second contact — an enrolled authenticator, or a phone
// number with SMS configured — proves it before the provider identity is
// linked. The emailed token proves the mailbox, one factor; the second contact
// proves the account holder. The mailbox never counts twice, so magic-link is
// never offered here.

type linkSecondFactorFixture struct {
	*linkClaimFixture
	sms []SMSCodeDelivery
}

func newLinkSecondFactorFixture(t *testing.T, on bool) *linkSecondFactorFixture {
	t.Helper()
	f := &linkSecondFactorFixture{linkClaimFixture: &linkClaimFixture{
		users:    NewMemoryUserStore(),
		sessions: NewMemorySessionStore(),
		links:    NewMemoryLinkedAccounts(),
		pending:  NewMemoryPendingLinks(),
	}}
	cfg := testConfig(testSecret)
	cfg.EmailVerificationMode = EmailVerificationModeLazy
	cfg.LinkSecondFactor = on
	cfg.SendSMSCode = func(_ context.Context, d SMSCodeDelivery) error {
		f.sms = append(f.sms, d)
		return nil
	}
	a, err := NewWithConfig(cfg,
		WithUserStore(f.users),
		WithSessionStore(f.sessions),
		WithOAuth(OAuthWiring{
			Service:        NewOAuthService(),
			LinkedAccounts: f.links,
			PendingLinks:   f.pending,
			SiteURL:        "https://app.example.com",
			TenantID:       "t1",
		}),
	)
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	f.auth = a
	return f
}

// holder creates a verified account, as its real holder would have.
func (f *linkSecondFactorFixture) holder(t *testing.T, email, phone string, totp bool) User {
	t.Helper()
	ctx := context.Background()
	user, _, err := f.auth.Register(ctx, RegisterInput{Email: email, Password: "holder-pass1", TenantID: "t1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := f.users.MarkEmailVerified(ctx, user.ID, "t1", true); err != nil {
		t.Fatal(err)
	}
	if phone != "" {
		if _, err := f.users.UpdatePhoneNumber(ctx, user.ID, "t1", phone); err != nil {
			t.Fatal(err)
		}
	}
	if totp {
		if err := f.users.UpdateTOTPSecret(ctx, user.ID, "t1", "JBSWY3DPEHPK3PXP", true); err != nil {
			t.Fatal(err)
		}
	}
	stored, _ := f.users.GetUserByID(ctx, user.ID, "t1")
	return stored
}

func (f *linkSecondFactorFixture) linkToken(t *testing.T, email, providerAccountID string) string {
	t.Helper()
	f.conflict(t, email, "google", providerAccountID)
	req, err := f.auth.LinkRequest(context.Background(), LinkRequestInput{Email: email, Provider: "google"})
	if err != nil {
		t.Fatalf("LinkRequest: %v", err)
	}
	return req.Token
}

func (f *linkSecondFactorFixture) linked(t *testing.T, providerAccountID string) bool {
	t.Helper()
	_, err := f.links.FindByProvider(context.Background(), "google", providerAccountID)
	return err == nil
}

func currentTOTP(t *testing.T, secret string) string {
	t.Helper()
	code, ok := generateTOTPCode(secret, time.Now().Unix()/30)
	if !ok {
		t.Fatal("generateTOTPCode failed")
	}
	return code
}

// Off by default: the realm decides, and nothing changes for one that has not.
func TestLinkSecondFactorIsOffByDefault(t *testing.T) {
	if DefaultConfig(testSecret).LinkSecondFactor {
		t.Fatal("LinkSecondFactor is on by default")
	}
	f := newLinkSecondFactorFixture(t, false)
	f.holder(t, "ada@example.com", "+390000000001", false)
	token := f.linkToken(t, "ada@example.com", "g-1")
	res, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: token})
	if err != nil || res.SecondFactor != nil {
		t.Fatalf("LinkVerify = %+v, %v; want a plain link", res, err)
	}
	if !f.linked(t, "g-1") {
		t.Fatal("not linked")
	}
}

func TestLinkSecondFactorAsksAndLinksNothingYet(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	f.holder(t, "ada@example.com", "+390000000001", true)
	token := f.linkToken(t, "ada@example.com", "g-1")
	res, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: token, LoginAfterLinking: true})
	if err != nil {
		t.Fatalf("LinkVerify: %v", err)
	}
	if res.SecondFactor == nil {
		t.Fatalf("result = %+v; want a second-factor request", res)
	}
	if got := res.SecondFactor.Methods; len(got) != 2 || got[0] != TwoFactorMethodTOTP || got[1] != TwoFactorMethodSMS {
		t.Errorf("methods = %v; want [totp sms] (never magic-link: the mailbox is the first factor)", got)
	}
	if res.LoggedIn || res.Tokens.AccessToken != "" || res.Challenge != nil {
		t.Errorf("a session or a step-up token was handed out before the second factor: %+v", res)
	}
	if f.linked(t, "g-1") {
		t.Fatal("linked before the second factor")
	}
	if len(f.sms) != 0 {
		t.Errorf("an SMS was sent without being asked for")
	}
}

func TestLinkSecondFactorBySMS(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	f.holder(t, "ada@example.com", "+390000000001", false)
	token := f.linkToken(t, "ada@example.com", "g-1")
	ctx := context.Background()

	res, err := f.auth.LinkVerify(ctx, LinkVerifyInput{Token: token, SecondFactorMethod: TwoFactorMethodSMS})
	if err != nil || res.SecondFactor == nil || !res.SecondFactor.CodeSent {
		t.Fatalf("LinkVerify(send sms) = %+v, %v; want CodeSent", res, err)
	}
	if len(f.sms) != 1 || f.sms[0].Phone != "+390000000001" {
		t.Fatalf("sms = %+v; want one code to the account's phone", f.sms)
	}
	if f.linked(t, "g-1") {
		t.Fatal("linked on the send step")
	}

	res, err = f.auth.LinkVerify(ctx, LinkVerifyInput{
		Token: token, LoginAfterLinking: true,
		SecondFactorMethod: TwoFactorMethodSMS, SecondFactorCode: f.sms[0].Code,
	})
	if err != nil {
		t.Fatalf("LinkVerify(code): %v", err)
	}
	if !res.LoggedIn || res.Tokens.AccessToken == "" || res.Challenge != nil || res.SecondFactor != nil {
		t.Fatalf("result = %+v; want a session: both factors are proven", res)
	}
	if !f.linked(t, "g-1") {
		t.Fatal("not linked after the second factor")
	}
}

func TestLinkSecondFactorByTOTP(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	user := f.holder(t, "ada@example.com", "", true)
	token := f.linkToken(t, "ada@example.com", "g-1")
	res, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{
		Token: token, LoginAfterLinking: true,
		SecondFactorMethod: TwoFactorMethodTOTP, SecondFactorCode: currentTOTP(t, user.TOTPSecret),
	})
	if err != nil {
		t.Fatalf("LinkVerify: %v", err)
	}
	if !res.LoggedIn || res.Challenge != nil {
		t.Fatalf("result = %+v; want a session, not a second challenge", res)
	}
	if !f.linked(t, "g-1") {
		t.Fatal("not linked")
	}
}

// A wrong code burns the token: the link token is long-lived next to a 6-digit
// code, so it must not become a guessing oracle. The user starts again from the
// provider sign-in.
func TestLinkSecondFactorWrongCodeBurnsTheToken(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	user := f.holder(t, "ada@example.com", "", true)
	token := f.linkToken(t, "ada@example.com", "g-1")
	ctx := context.Background()
	wrong := "000000"
	if currentTOTP(t, user.TOTPSecret) == wrong {
		wrong = "111111"
	}
	_, err := f.auth.LinkVerify(ctx, LinkVerifyInput{Token: token, SecondFactorMethod: TwoFactorMethodTOTP, SecondFactorCode: wrong})
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("err = %v; want ErrInvalidCode", err)
	}
	if f.linked(t, "g-1") {
		t.Fatal("linked on a wrong code")
	}
	_, err = f.auth.LinkVerify(ctx, LinkVerifyInput{Token: token, SecondFactorMethod: TwoFactorMethodTOTP, SecondFactorCode: currentTOTP(t, user.TOTPSecret)})
	if err == nil {
		t.Fatal("the token survived a wrong code")
	}
}

func TestLinkSecondFactorRefusesAMethodTheAccountLacks(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	f.holder(t, "ada@example.com", "+390000000001", false)
	token := f.linkToken(t, "ada@example.com", "g-1")
	_, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: token, SecondFactorMethod: TwoFactorMethodTOTP, SecondFactorCode: "123456"})
	if !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("err = %v; want ErrInvalidCode", err)
	}
	for _, m := range []string{TwoFactorMethodMagicLink, "email"} {
		token := f.linkToken(t, "ada@example.com", "g-2")
		if _, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: token, SecondFactorMethod: m, SecondFactorCode: "x"}); err == nil {
			t.Errorf("method %q accepted as the second factor", m)
		}
	}
	if f.linked(t, "g-1") || f.linked(t, "g-2") {
		t.Fatal("linked without a valid second factor")
	}
}

// No second contact: the mailbox is all the account has, and the link proceeds
// as before. Magic-link being configured does not make a second contact.
func TestLinkSecondFactorWithoutASecondContactLinks(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	f.holder(t, "ada@example.com", "", false)
	token := f.linkToken(t, "ada@example.com", "g-1")
	res, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: token})
	if err != nil || res.SecondFactor != nil {
		t.Fatalf("LinkVerify = %+v, %v; want a plain link", res, err)
	}
	if !f.linked(t, "g-1") {
		t.Fatal("not linked")
	}
}

// An unverified account is claimed (link_claim.go): whatever phone it carries
// was set by whoever registered it, an unproven party, so it is not asked for.
func TestLinkSecondFactorIgnoresTheContactsOfAnUnverifiedAccount(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	user, tokens := f.preRegister(t, "victim@example.com")
	if _, err := f.users.UpdatePhoneNumber(context.Background(), user.ID, "t1", "+390000000009"); err != nil {
		t.Fatal(err)
	}
	token := f.linkToken(t, "victim@example.com", "g-1")
	res, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: token})
	if err != nil || res.SecondFactor != nil {
		t.Fatalf("LinkVerify = %+v, %v; want the claim, not a factor on the pre-registrant's phone", res, err)
	}
	if len(f.sms) != 0 {
		t.Error("an SMS went to the pre-registrant's phone")
	}
	f.assertClaimed(t, user, tokens)
}

// The authenticated path links an address to the signed-in caller's own
// account: the caller already proved the account, so nothing more is asked.
func TestLinkSecondFactorLeavesTheAuthenticatedPathAlone(t *testing.T) {
	f := newLinkSecondFactorFixture(t, true)
	f.holder(t, "ada@example.com", "+390000000001", false)
	_, tokens, err := f.auth.Login(context.Background(), LoginInput{Email: "ada@example.com", Password: "holder-pass1", TenantID: "t1"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	req, err := f.auth.LinkRequest(context.Background(), LinkRequestInput{Email: "ada.alt@example.com", Provider: "email", AccessToken: tokens.AccessToken})
	if err != nil {
		t.Fatalf("LinkRequest: %v", err)
	}
	res, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: req.Token})
	if err != nil || res.SecondFactor != nil {
		t.Fatalf("LinkVerify = %+v, %v; want a plain link", res, err)
	}
}
