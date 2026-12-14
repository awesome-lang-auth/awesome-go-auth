package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The provider grants on the admin deletion, a link that cannot be deleted,
// and a provider account bound again: the review round of the Apple preset.

// adminDelete serves DELETE <admin>/api/users/:id on f's Auth behind an open
// policy, with the grants knob as given.
func (f *appleFixture) adminDelete(t *testing.T, userID string, revokeGrants bool) int {
	t.Helper()
	cfg := DefaultHTTPConfig()
	cfg.Admin = AdminOptions{Enabled: true, AccessPolicy: AdminOpen(), DeleteUserRevokesProviderGrants: revokeGrants}
	req := httptest.NewRequest(http.MethodDelete, "/admin/api/users/"+userID, nil)
	rec := httptest.NewRecorder()
	f.auth.AdminHandler(cfg).ServeHTTP(rec, req)
	return rec.Code
}

func TestAdminUserDeletionRevokesTheAppleGrantWhenAsked(t *testing.T) {
	t.Run("asked: revoked once, links gone, a retry revokes nothing more", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})

		if got := f.adminDelete(t, result.User.ID, true); got != http.StatusOK {
			t.Fatalf("DELETE = %d, want 200", got)
		}
		revokes := f.apple.revokes()
		if len(revokes) != 1 {
			t.Fatalf("revoke endpoint called %d times, want exactly once", len(revokes))
		}
		if got := revokes[0]; got.Get("token") != "apple-refresh-"+code || got.Get("token_type_hint") != "refresh_token" || got.Get("client_id") != appleTestBundleID {
			t.Fatalf("revoke form = %v, want the kept refresh token under the bundle id", got)
		}
		if err := f.apple.clientAuthenticated(revokes[0]); err != nil {
			t.Fatalf("the revocation's client secret would be refused: %v", err)
		}
		if failures := f.revokeFailures(); len(failures) != 0 {
			t.Fatalf("failures = %+v", failures)
		}
		if _, err := f.links.FindByProvider(context.Background(), "apple", appleTestSub); err == nil {
			t.Fatal("the apple link survived the deletion")
		}
		// An erasure saga that retries its call: the user is gone, the store
		// answers as before, and nothing is revoked a second time.
		if got := f.adminDelete(t, result.User.ID, true); got != http.StatusInternalServerError {
			t.Fatalf("second DELETE = %d, want the store's 500 as before", got)
		}
		if n := len(f.apple.revokes()); n != 1 {
			t.Fatalf("revoke endpoint called %d times after the retry, want still 1", n)
		}
		again := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims())})
		if again.User.ID == result.User.ID {
			t.Fatal("the deleted account signed in again")
		}
	})

	t.Run("not asked: the reference's one row, nothing revoked", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})

		if got := f.adminDelete(t, result.User.ID, false); got != http.StatusOK {
			t.Fatalf("DELETE = %d, want 200", got)
		}
		if n := len(f.apple.revokes()); n != 0 {
			t.Fatalf("revoke endpoint called %d times, want 0 without the knob", n)
		}
		if failures := f.revokeFailures(); len(failures) != 0 {
			t.Fatalf("failures = %+v, want none", failures)
		}
		if _, err := f.links.FindByProvider(context.Background(), "apple", appleTestSub); err != nil {
			t.Fatal("the link went without the knob; the route deletes one row and nothing attached to it")
		}
	})

	t.Run("asked, but the user cannot be deleted: nothing revoked", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})
		if got := f.adminDelete(t, "usr_nobody", true); got != http.StatusInternalServerError {
			t.Fatalf("DELETE of an unknown id = %d, want the store's 500", got)
		}
		if n := len(f.apple.revokes()); n != 0 {
			t.Fatalf("revoke endpoint called %d times, want 0", n)
		}
	})

	t.Run("asked, with no OAuth wired: the row goes as before", func(t *testing.T) {
		users := NewMemoryUserStore()
		a, err := newTestAuth(WithUserStore(users))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := users.CreateUser(context.Background(), User{ID: "usr_plain", Email: "plain@example.com", TenantID: "t1"}); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultHTTPConfig()
		cfg.Admin = AdminOptions{Enabled: true, AccessPolicy: AdminOpen(), DeleteUserRevokesProviderGrants: true}
		rec := httptest.NewRecorder()
		a.AdminHandler(cfg).ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/admin/api/users/usr_plain", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("DELETE = %d, want 200", rec.Code)
		}
		if _, err := users.FindUserByID(context.Background(), "usr_plain"); err == nil {
			t.Fatal("the user survived")
		}
	})
}

// undeletableLinks is a link store whose Delete fails.
type undeletableLinks struct{ *MemoryLinkedAccounts }

func (undeletableLinks) Delete(context.Context, string) error {
	return errors.New("ProvisionedThroughputExceededException")
}

func TestALinkThatCannotBeDeletedIsReported(t *testing.T) {
	f := newAppleFixtureWithLinks(t, nil, func(m *MemoryLinkedAccounts) LinkedAccountStore { return undeletableLinks{m} })
	code := f.apple.issueCode(appleTestSub, appleTestBundleID)
	result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})

	if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: result.User.ID, TenantID: "t1"}); err != nil {
		t.Fatalf("DeleteAccount = %v, want the deletion to stand", err)
	}
	// The grant is still revoked: the token was read before the deletion.
	if n := len(f.apple.revokes()); n != 1 {
		t.Fatalf("revoke endpoint called %d times, want once", n)
	}
	failures := f.revokeFailures()
	if len(failures) != 1 || !errors.Is(failures[0].Err, ErrLinkNotDeleted) || failures[0].Provider != "apple" ||
		failures[0].ProviderAccountID != appleTestSub || failures[0].UserID != result.User.ID {
		t.Fatalf("failures = %+v, want one ErrLinkNotDeleted naming the apple link", failures)
	}
	if strings.Contains(failures[0].Err.Error(), "apple-refresh-") {
		t.Fatalf("the failure carries the token: %v", failures[0].Err)
	}
}

func TestBindingAProviderAccountAgainKeepsItsGrant(t *testing.T) {
	t.Run("an explicit link to another account", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})
		other, _, err := f.auth.Register(context.Background(), RegisterInput{Email: "other@example.com", Password: "password1", TenantID: "t1"})
		if err != nil {
			t.Fatal(err)
		}
		verified := true
		info := OAuthUserInfo{Provider: "apple", ProviderID: appleTestSub, Email: "other@example.com", EmailVerified: &verified}
		if _, _, err := f.auth.oauth.Service.HandleCallbackWithPolicy(context.Background(), f.auth.service, f.links, info, "t1", other.ID, DefaultOAuthProvisioning()); err != nil {
			t.Fatalf("HandleCallbackWithPolicy: %v", err)
		}
		link := f.appleLink(t)
		if link.UserID != other.ID || link.RevocationToken != "apple-refresh-"+code || link.RevocationClientID != appleTestBundleID {
			t.Fatalf("link = %+v, want it bound to the other account with the grant carried over", link)
		}
		if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: other.ID, TenantID: "t1"}); err != nil {
			t.Fatal(err)
		}
		if revokes := f.apple.revokes(); len(revokes) != 1 || revokes[0].Get("token") != "apple-refresh-"+code {
			t.Fatalf("revokes = %v, want the carried grant revoked once", revokes)
		}
		if failures := f.revokeFailures(); len(failures) != 0 {
			t.Fatalf("failures = %+v", failures)
		}
	})

	t.Run("a link token for a provider account already bound", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})
		other, _, err := f.auth.Register(context.Background(), RegisterInput{Email: "other@example.com", Password: "password1", TenantID: "t1"})
		if err != nil {
			t.Fatal(err)
		}
		const token = "link-token-for-the-test"
		meta := OAuthPendingMeta{Provider: "apple", UserID: other.ID, TenantID: "t1", Email: "other@example.com",
			ProviderAccountID: appleTestSub, ExpiresAt: time.Now().Add(time.Hour)}
		if err := f.pending.Save(context.Background(), linkTokenKey(token), meta, time.Hour); err != nil {
			t.Fatal(err)
		}
		if _, err := f.auth.LinkVerify(context.Background(), LinkVerifyInput{Token: token}); err != nil {
			t.Fatalf("LinkVerify: %v", err)
		}
		link := f.appleLink(t)
		if link.UserID != other.ID || link.RevocationToken != "apple-refresh-"+code || link.RevocationClientID != appleTestBundleID {
			t.Fatalf("link = %+v, want it bound to the other account with the grant carried over", link)
		}
	})
}
