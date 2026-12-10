package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Tests for what linking does to an account whose address was never verified.
//
// The pre-registration shape: somebody registers the victim's address first,
// with a password of their own. Under EmailVerificationModeLazy the account
// signs in while unverified; under strict it cannot until somebody proves the
// address. Later the victim signs in with a provider that asserts the same
// address, lands on the account conflict, and proves the mailbox through the
// emailed /link-request token. The link then hands the victim the account —
// and, without the claim below, leaves the pre-registrant's password, sessions,
// authenticator and pending email change working on it.

type linkClaimFixture struct {
	auth     *Auth
	users    *MemoryUserStore
	sessions *MemorySessionStore
	links    *MemoryLinkedAccounts
	pending  *MemoryPendingLinks
}

func newLinkClaimFixture(t *testing.T, sessions SessionStore, provisioning *OAuthProvisioning) *linkClaimFixture {
	t.Helper()
	f := &linkClaimFixture{
		users:    NewMemoryUserStore(),
		sessions: NewMemorySessionStore(),
		links:    NewMemoryLinkedAccounts(),
		pending:  NewMemoryPendingLinks(),
	}
	if sessions == nil {
		sessions = f.sessions
	}
	cfg := testConfig(testSecret)
	cfg.EmailVerificationMode = EmailVerificationModeLazy
	a, err := NewWithConfig(cfg,
		WithUserStore(f.users),
		WithSessionStore(sessions),
		WithOAuth(OAuthWiring{
			Service:        NewOAuthService(),
			LinkedAccounts: f.links,
			PendingLinks:   f.pending,
			SiteURL:        "https://app.example.com",
			TenantID:       "t1",
			Provisioning:   provisioning,
		}),
	)
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	f.auth = a
	return f
}

// preRegister creates the unverified account the way a stranger would: a
// self-registration under lazy verification, a session, an authenticator and a
// pending change of address to a mailbox of their own.
func (f *linkClaimFixture) preRegister(t *testing.T, email string) (User, AuthTokens) {
	t.Helper()
	ctx := context.Background()
	user, tokens, err := f.auth.Register(ctx, RegisterInput{Email: email, Password: "intruder-pass1", TenantID: "t1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if user.IsEmailVerified {
		t.Fatal("precondition: under lazy verification a self-registered address is unverified")
	}
	if tokens.RefreshToken == "" {
		t.Fatal("precondition: the pre-registrant holds a session")
	}
	if err := f.users.UpdateTOTPSecret(ctx, user.ID, "t1", "JBSWY3DPEHPK3PXP", true); err != nil {
		t.Fatalf("UpdateTOTPSecret: %v", err)
	}
	if err := f.users.UpdateEmailChangeToken(ctx, user.ID, "t1", "intruder@example.org", "hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("UpdateEmailChangeToken: %v", err)
	}
	return user, tokens
}

// conflict stashes what an OAuth callback stashes on OAUTH_ACCOUNT_CONFLICT.
func (f *linkClaimFixture) conflict(t *testing.T, email, provider, providerAccountID string) {
	t.Helper()
	if err := f.pending.Save(context.Background(), pendingLinkKey(email, provider), OAuthPendingMeta{
		Provider: provider, TenantID: "t1", Email: email, ProviderAccountID: providerAccountID,
		ExpiresAt: time.Now().Add(time.Hour),
	}, time.Hour); err != nil {
		t.Fatalf("stash: %v", err)
	}
}

func (f *linkClaimFixture) assertClaimed(t *testing.T, user User, tokens AuthTokens) {
	t.Helper()
	ctx := context.Background()
	if _, _, err := f.auth.Login(ctx, LoginInput{Email: user.Email, Password: "intruder-pass1", TenantID: "t1"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the pre-registrant's password still signs in: err = %v", err)
	}
	if _, err := f.auth.Refresh(ctx, tokens.RefreshToken); err == nil {
		t.Error("the pre-registrant's session still refreshes")
	}
	stored, err := f.users.GetUserByID(ctx, user.ID, "t1")
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if stored.PasswordHash != "" {
		t.Error("the password hash is still stored")
	}
	if stored.IsTOTPEnabled || stored.TOTPSecret != "" {
		t.Error("the pre-registrant's authenticator is still enrolled")
	}
	if stored.PendingEmail != "" || stored.EmailChangeTokenHash != "" {
		t.Error("the pre-registrant's pending change of address survived")
	}
	if !stored.IsEmailVerified {
		t.Error("the address the link proved is not marked verified")
	}
}

func TestLinkVerifyClaimsAnUnverifiedAccount(t *testing.T) {
	f := newLinkClaimFixture(t, nil, nil)
	ctx := context.Background()
	user, tokens := f.preRegister(t, "victim@example.com")
	f.conflict(t, "victim@example.com", "google", "g-123")

	req, err := f.auth.LinkRequest(ctx, LinkRequestInput{Email: "victim@example.com", Provider: "google"})
	if err != nil {
		t.Fatalf("LinkRequest: %v", err)
	}
	if _, err := f.auth.LinkVerify(ctx, LinkVerifyInput{Token: req.Token}); err != nil {
		t.Fatalf("LinkVerify: %v", err)
	}

	link, err := f.links.FindByProvider(ctx, "google", "g-123")
	if err != nil || link.UserID != user.ID {
		t.Fatalf("link = %+v, %v; want the provider identity bound to %s", link, err, user.ID)
	}
	f.assertClaimed(t, user, tokens)
}

// A verified account was proven by its holder before; the link adds an
// identity and takes nothing away.
func TestLinkVerifyLeavesAVerifiedAccountAlone(t *testing.T) {
	f := newLinkClaimFixture(t, nil, nil)
	ctx := context.Background()
	user, tokens := f.preRegister(t, "owner@example.com")
	if err := f.users.MarkEmailVerified(ctx, user.ID, "t1", true); err != nil {
		t.Fatal(err)
	}
	f.conflict(t, "owner@example.com", "google", "g-456")

	req, err := f.auth.LinkRequest(ctx, LinkRequestInput{Email: "owner@example.com", Provider: "google"})
	if err != nil {
		t.Fatalf("LinkRequest: %v", err)
	}
	if _, err := f.auth.LinkVerify(ctx, LinkVerifyInput{Token: req.Token}); err != nil {
		t.Fatalf("LinkVerify: %v", err)
	}
	if _, err := f.auth.Refresh(ctx, tokens.RefreshToken); err != nil {
		t.Errorf("the holder's session was ended: %v", err)
	}
	stored, _ := f.users.GetUserByID(ctx, user.ID, "t1")
	if stored.PasswordHash == "" || !stored.IsTOTPEnabled {
		t.Error("a verified account lost its password or its authenticator to a link")
	}
}

// The authenticated /link-request carries no provider identity: the signed-in
// caller links an address to its own account. That proves the linked address,
// not the account's, so the account keeps what it has.
func TestLinkVerifyOnTheAuthenticatedPathClaimsNothing(t *testing.T) {
	f := newLinkClaimFixture(t, nil, nil)
	ctx := context.Background()
	user, tokens := f.preRegister(t, "self@example.com")

	req, err := f.auth.LinkRequest(ctx, LinkRequestInput{Email: "other@example.com", Provider: "email", AccessToken: tokens.AccessToken})
	if err != nil {
		t.Fatalf("LinkRequest: %v", err)
	}
	if _, err := f.auth.LinkVerify(ctx, LinkVerifyInput{Token: req.Token}); err != nil {
		t.Fatalf("LinkVerify: %v", err)
	}
	if _, err := f.auth.Refresh(ctx, tokens.RefreshToken); err != nil {
		t.Errorf("the caller's session was ended: %v", err)
	}
	stored, _ := f.users.GetUserByID(ctx, user.ID, "t1")
	if stored.PasswordHash == "" {
		t.Error("the caller's password was cleared by linking another address")
	}
}

// sessionsWithoutRevocation hides the two revocation interfaces of the store it
// wraps, which is what a host-supplied store implementing neither looks like.
type sessionsWithoutRevocation struct{ SessionStore }

// Without a way to end the pre-registrant's sessions the claim cannot be made
// whole, so nothing is written: no link, and the token still works for a retry
// once the store can.
func TestLinkVerifyRefusesAClaimItCannotComplete(t *testing.T) {
	base := NewMemorySessionStore()
	f := newLinkClaimFixture(t, sessionsWithoutRevocation{base}, nil)
	ctx := context.Background()
	user, _ := f.preRegister(t, "victim@example.com")
	f.conflict(t, "victim@example.com", "google", "g-789")

	req, err := f.auth.LinkRequest(ctx, LinkRequestInput{Email: "victim@example.com", Provider: "google"})
	if err != nil {
		t.Fatalf("LinkRequest: %v", err)
	}
	if _, err := f.auth.LinkVerify(ctx, LinkVerifyInput{Token: req.Token}); err == nil {
		t.Fatal("LinkVerify linked an unverified account whose sessions it could not end")
	}
	if _, err := f.links.FindByProvider(ctx, "google", "g-789"); err == nil {
		t.Error("the provider identity was bound although the claim failed")
	}
	if _, err := f.pending.Get(ctx, linkTokenKey(req.Token)); err != nil {
		t.Error("the link token was spent although nothing was linked")
	}
	stored, _ := f.users.GetUserByID(ctx, user.ID, "t1")
	if stored.IsEmailVerified {
		t.Error("the address was marked verified although the claim failed")
	}
}

// onEmailMatch: link binds the provider identity to the account holding the
// address on the callback itself. When the provider vouched for the address,
// that is the same proof the emailed token is, and the same claim follows.
func TestCallbackLinkModeClaimsAnUnverifiedAccount(t *testing.T) {
	policy := OAuthProvisioning{AutoCreate: true, OnEmailMatch: OAuthEmailMatchLink}
	f := newLinkClaimFixture(t, nil, &policy)
	ctx := context.Background()
	user, tokens := f.preRegister(t, "victim@example.com")

	verified := true
	got, _, err := f.auth.oauth.Service.HandleCallbackWithPolicy(ctx, f.auth.service, f.links, OAuthUserInfo{
		Provider: "google", ProviderID: "g-cb", Email: "victim@example.com", EmailVerified: &verified,
	}, "t1", "", policy)
	if err != nil {
		t.Fatalf("HandleCallbackWithPolicy: %v", err)
	}
	if got.ID != user.ID {
		t.Fatalf("callback resolved %s, want %s", got.ID, user.ID)
	}
	f.assertClaimed(t, user, tokens)
}
