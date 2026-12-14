package wiretest

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"
)

// Conformance cases for POST <prefix>/oauth/{provider}/native, the native
// id-token sign-in (oauth_native.go). The reference has no such route, so
// every value asserted here is this port's own: the deviation
// oauth-native-id-token-sign-in in compatibility.go is the contract.

// The native terms the fixture's provider carries.
const (
	nativeIssuer   = "https://idp.example.com"
	nativeAudience = "native-client.apps.example.com"
	nativeKid      = "native-k1"
	// nativeRawNonce is what the app keeps; the provider is given its hash.
	nativeRawNonce = "n-0123456789abcdef-raw-nonce"
)

// nativeKeys are generated once per test binary: an RSA-2048 key costs tens of
// milliseconds, and every adapter runs every case.
var (
	nativeKeysOnce sync.Once
	nativeKeyPair  *rsa.PrivateKey
	nativeRogueKey *rsa.PrivateKey
)

func nativeTestKeys(t *testing.T) (published, rogue *rsa.PrivateKey) {
	t.Helper()
	nativeKeysOnce.Do(func() {
		var err error
		if nativeKeyPair, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if nativeRogueKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return nativeKeyPair, nativeRogueKey
}

// fakeIDTokenIssuer publishes one signing key as a JWKS and mints id tokens.
// The rogue key is never published: a token it signs is what a forger holds.
type fakeIDTokenIssuer struct {
	server    *httptest.Server
	published *rsa.PrivateKey
	rogue     *rsa.PrivateKey

	mu   sync.Mutex
	down bool
}

func newFakeIDTokenIssuer(t *testing.T) *fakeIDTokenIssuer {
	t.Helper()
	published, rogue := nativeTestKeys(t)
	issuer := &fakeIDTokenIssuer{published: published, rogue: rogue}
	jwk, err := auth.NewRSAJWK(&published.PublicKey, nativeKid)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(auth.JWKS{Keys: []auth.JWK{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	issuer.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		issuer.mu.Lock()
		down := issuer.down
		issuer.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	t.Cleanup(issuer.server.Close)
	return issuer
}

func (i *fakeIDTokenIssuer) jwksURL() string { return i.server.URL + "/certs" }

func (i *fakeIDTokenIssuer) setDown(down bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.down = down
}

// nativeNonceHashOf is the provider-side nonce for a raw nonce: SHA-256,
// lowercase hex.
func nativeNonceHashOf(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// claims is a valid id token's claim set for the fixture's provider account,
// the shape Google's id tokens carry. A case edits the copy it gets. jti is
// fresh on every call, as a provider's is, so two tokens minted within the
// same second are two tokens: RS256 signatures are deterministic.
func (i *fakeIDTokenIssuer) claims() map[string]any {
	now := time.Now()
	jti := make([]byte, 8)
	if _, err := rand.Read(jti); err != nil {
		panic(err)
	}
	return map[string]any{
		"jti":            hex.EncodeToString(jti),
		"iss":            nativeIssuer,
		"aud":            nativeAudience,
		"azp":            nativeAudience,
		"sub":            "acme-1",
		"email":          "oauth@example.com",
		"email_verified": true,
		"name":           "OAuth User",
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
		"nonce":          nativeNonceHashOf(nativeRawNonce),
	}
}

func (i *fakeIDTokenIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	token, err := auth.BuildRS256JWT(i.published, nativeKid, claims)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (i *fakeIDTokenIssuer) token(t *testing.T) string { return i.sign(t, i.claims()) }

func (f *oauthFixture) nativeRequest(t *testing.T, provider, idToken, nonce string) *http.Request {
	t.Helper()
	body := map[string]any{}
	if idToken != "" {
		body["idToken"] = idToken
	}
	if nonce != "" {
		body["nonce"] = nonce
	}
	return f.Request(http.MethodPost, "/oauth/"+provider+"/native", body)
}

// native posts a token and the fixture's raw nonce in bearer mode, the way a
// native app calls the route.
func (f *oauthFixture) native(t *testing.T, idToken string) *httptest.ResponseRecorder {
	t.Helper()
	req := f.nativeRequest(t, testProvider, idToken, nativeRawNonce)
	req.Header.Set("X-Auth-Strategy", "bearer")
	return f.Do(req)
}

// bearerUser resolves whose session a bearer-mode answer carries, and checks
// it was opened as an OAuth sign-in (amr [oauth]).
func (f *oauthFixture) bearerUser(t *testing.T, rec *httptest.ResponseRecorder) auth.User {
	t.Helper()
	body := Body(t, rec)
	AssertKeys(t, body, "success", "accessToken", "refreshToken")
	access, _ := body["accessToken"].(string)
	assertAMR(t, access, auth.AMROAuth)
	user, err := f.Auth.Me(context.Background(), access)
	if err != nil {
		t.Fatalf("resolve the issued session: %v", err)
	}
	return user
}

func (f *oauthFixture) assertNoAccountFor(t *testing.T, email string) {
	t.Helper()
	if _, err := f.users.GetUserByEmail(context.Background(), email, "t1"); err == nil {
		t.Fatalf("an account for %s exists after a refused sign-in", email)
	}
	if _, err := f.links.FindByProvider(context.Background(), testProvider, "acme-1"); err == nil {
		t.Fatal("a link for the provider account exists after a refused sign-in")
	}
}

func testOAuthNative(t *testing.T, mount Mounter) {
	t.Run("a valid id token signs the provider account in with a bearer pair", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		rec := f.native(t, issuer.token(t))

		AssertStatus(t, rec, http.StatusOK)
		AssertNoCookies(t, rec)
		user := f.bearerUser(t, rec)
		if user.Email != "oauth@example.com" {
			t.Fatalf("session email = %q, want the token's address", user.Email)
		}
		link, err := f.links.FindByProvider(context.Background(), testProvider, "acme-1")
		if err != nil || link.UserID != user.ID {
			t.Fatalf("link = %+v (%v), want the provider account bound to the new account", link, err)
		}
		// The second sign-in of the same provider account resolves the link.
		rec = f.native(t, issuer.token(t))
		AssertStatus(t, rec, http.StatusOK)
		if got := f.bearerUser(t, rec).ID; got != user.ID {
			t.Fatalf("second sign-in resolved %q, want the linked %q", got, user.ID)
		}
	})

	t.Run("givenName and familyName name the account the sign-in creates, and only that", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		send := func(given string) *httptest.ResponseRecorder {
			req := f.Request(http.MethodPost, "/oauth/"+testProvider+"/native", map[string]any{
				"idToken": issuer.token(t), "nonce": nativeRawNonce,
				"givenName": given, "familyName": "Rossi",
				// A provider without a revocation endpoint ignores the code.
				"authorizationCode": "code-nobody-exchanges",
			})
			req.Header.Set("X-Auth-Strategy", "bearer")
			return f.Do(req)
		}
		rec := send(" Anna ")
		AssertStatus(t, rec, http.StatusOK)
		user := f.bearerUser(t, rec)
		if user.FirstName != "Anna" || user.LastName != "Rossi" {
			t.Fatalf("created account named %q %q, want Anna Rossi", user.FirstName, user.LastName)
		}
		rec = send("Mallory")
		AssertStatus(t, rec, http.StatusOK)
		if got := f.bearerUser(t, rec).FirstName; got != "Anna" {
			t.Fatalf("a later sign-in renamed the account to %q", got)
		}
		if link, err := f.links.FindByProvider(context.Background(), testProvider, "acme-1"); err != nil || link.RevocationToken != "" {
			t.Fatalf("link = %+v (%v), want no revocation token for a provider without RevokeURL", link, err)
		}
	})

	t.Run("without X-Auth-Strategy the session is set as cookies", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		rec := f.Do(f.nativeRequest(t, testProvider, issuer.token(t), nativeRawNonce))
		AssertStatus(t, rec, http.StatusOK)
		AssertKeys(t, Body(t, rec), "success")
		if got := f.sessionUser(t, rec).Email; got != "oauth@example.com" {
			t.Fatalf("cookie session email = %q", got)
		}
	})

	// The four refusals the plan names, and the rest of what a forged, stale
	// or misdirected token can get wrong. One answer for every refusal of the
	// token itself; the nonce has its own.
	t.Run("refusals", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			token func(i *fakeIDTokenIssuer, t *testing.T) string
			nonce string
			err   auth.HTTPError
		}{
			{
				name: "wrong audience",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					c["aud"], c["azp"] = "someone-elses-client.apps.example.com", "someone-elses-client.apps.example.com"
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "expired token",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					c["iat"], c["exp"] = time.Now().Add(-2*time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name:  "nonce mismatch",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string { return i.token(t) },
				nonce: "a-different-raw-nonce-0123456789",
				err:   auth.HTTPErrOAuthNonceMismatch,
			},
			{
				// The raw nonce in the claim, as a client that forgot to hash it
				// would send it. Accepting it would let anyone holding the token
				// read the nonce off it and present both.
				name: "the raw nonce in the token instead of its hash",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					c["nonce"] = nativeRawNonce
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthNonceMismatch,
			},
			{
				name: "no nonce in the token",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					delete(c, "nonce")
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthNonceMismatch,
			},
			{
				name:  "a raw nonce too short to be random",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string { return i.token(t) },
				nonce: "short",
				err:   auth.HTTPErrOAuthNonceMismatch,
			},
			{
				name: "unknown kid",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					token, err := auth.BuildRS256JWT(i.rogue, "rogue-kid", i.claims())
					if err != nil {
						t.Fatal(err)
					}
					return token
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "the published kid over another key's signature",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					token, err := auth.BuildRS256JWT(i.rogue, nativeKid, i.claims())
					if err != nil {
						t.Fatal(err)
					}
					return token
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "wrong issuer",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					c["iss"] = "https://evil.example.com"
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "no exp",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					delete(c, "exp")
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "iat in the future",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					c["iat"] = time.Now().Add(10 * time.Minute).Unix()
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "no sub",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					delete(c, "sub")
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "several audiences and a foreign azp",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					c := i.claims()
					c["aud"] = []any{nativeAudience, "other.apps.example.com"}
					c["azp"] = "other.apps.example.com"
					return i.sign(t, c)
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "alg none",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					return unsignedToken(t, `{"alg":"none","kid":"`+nativeKid+`"}`, i.claims())
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name: "alg HS256",
				token: func(i *fakeIDTokenIssuer, t *testing.T) string {
					return unsignedToken(t, `{"alg":"HS256","kid":"`+nativeKid+`"}`, i.claims())
				},
				err: auth.HTTPErrOAuthIDTokenInvalid,
			},
			{
				name:  "not a JWS at all",
				token: func(*fakeIDTokenIssuer, *testing.T) string { return "not-a-token" },
				err:   auth.HTTPErrOAuthIDTokenInvalid,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				issuer := newFakeIDTokenIssuer(t)
				f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
				nonce := tc.nonce
				if nonce == "" {
					nonce = nativeRawNonce
				}
				req := f.nativeRequest(t, testProvider, tc.token(issuer, t), nonce)
				req.Header.Set("X-Auth-Strategy", "bearer")
				rec := f.Do(req)
				AssertError(t, rec, tc.err.Status, tc.err.Message, tc.err.Code)
				AssertNoCookies(t, rec)
				f.assertNoAccountFor(t, "oauth@example.com")
			})
		}
	})

	t.Run("several audiences with an accepted azp sign in", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		c := issuer.claims()
		c["aud"] = []any{"other.apps.example.com", nativeAudience}
		AssertStatus(t, f.native(t, issuer.sign(t, c)), http.StatusOK)
	})

	t.Run("a token is spent once", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		token := issuer.token(t)
		AssertStatus(t, f.native(t, token), http.StatusOK)
		rec := f.native(t, token)
		AssertError(t, rec, http.StatusUnauthorized, auth.HTTPErrOAuthIDTokenReplayed.Message, auth.CodeOAuthIDTokenReplayed)
		AssertNoCookies(t, rec)
	})

	// The spent record is keyed on what the signature covers, not on the
	// token's spelling: base64url decoding ignores the unused low bits of the
	// last signature character and any CR or LF, so one signature has several
	// spellings that all verify.
	t.Run("a re-spelled signature is the same spent token", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		token := issuer.token(t)
		variants := map[string]string{
			"low bit of the last signature character flipped": respellSignatureTail(t, token),
			"line feed inside the signature":                  respellSignatureNewline(t, token),
		}
		for name, variant := range variants {
			assertSameSignature(t, name, token, variant)
		}
		AssertStatus(t, f.native(t, token), http.StatusOK)
		for name, variant := range variants {
			rec := f.native(t, variant)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s: status %d, want 401 OAUTH_ID_TOKEN_REPLAYED; body %s", name, rec.Code, rec.Body.String())
				continue
			}
			AssertError(t, rec, http.StatusUnauthorized, auth.HTTPErrOAuthIDTokenReplayed.Message, auth.CodeOAuthIDTokenReplayed)
			AssertNoCookies(t, rec)
		}
	})

	t.Run("a spent-token record that cannot be read fails closed", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer, unreadableNativeRecords: true})
		rec := f.native(t, issuer.token(t))
		AssertError(t, rec, http.StatusInternalServerError, auth.HTTPErrInternal.Message, auth.HTTPErrInternal.Code)
		AssertNoCookies(t, rec)
		f.assertNoAccountFor(t, "oauth@example.com")
	})

	t.Run("missing fields", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		AssertError(t, f.Do(f.nativeRequest(t, testProvider, "", nativeRawNonce)),
			http.StatusBadRequest, auth.HTTPErrIDTokenRequired.Message, auth.CodeIDTokenRequired)
		AssertError(t, f.Do(f.nativeRequest(t, testProvider, issuer.token(t), "")),
			http.StatusBadRequest, auth.HTTPErrNonceRequired.Message, auth.CodeNonceRequired)
	})

	t.Run("a provider without native audiences is not configured for it", func(t *testing.T) {
		f := newOAuthFixture(t, mount, fixtureOptions{})
		AssertError(t, f.Do(f.nativeRequest(t, testProvider, "x", nativeRawNonce)),
			http.StatusNotFound, testProvider+" OAuth not configured", "")
		AssertError(t, f.Do(f.nativeRequest(t, "google", "x", nativeRawNonce)),
			http.StatusNotFound, "Google OAuth not configured", "")
	})

	t.Run("without the pending-link store the route is not offered", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer, omitPending: true})
		AssertError(t, f.native(t, issuer.token(t)), http.StatusNotImplemented,
			auth.HTTPErrNotImplemented.Message, auth.HTTPErrNotImplemented.Code)
		f.assertNoAccountFor(t, "oauth@example.com")
	})

	t.Run("keys the provider does not serve are this server's 503", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		issuer.setDown(true)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		AssertError(t, f.native(t, issuer.token(t)), http.StatusServiceUnavailable,
			auth.HTTPErrOAuthProviderUnavailable.Message, auth.CodeOAuthProviderUnavailable)
	})

	// The account-linking policy is the callback's, unchanged: the default
	// answers an address another account holds with the conflict, which the
	// app resolves through link-request and link-verify.
	t.Run("an address another account holds is a 409 conflict and links nothing", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		holder, holderTokens := f.Seed("oauth@example.com")

		rec := f.native(t, issuer.token(t))
		AssertStatus(t, rec, http.StatusConflict)
		body := Body(t, rec)
		AssertKeys(t, body, "error", "code", "provider", "email")
		if body["code"] != auth.CodeOAuthAccountConflict || body["provider"] != testProvider || body["email"] != "oauth@example.com" {
			t.Fatalf("conflict body = %v", body)
		}
		AssertNoCookies(t, rec)
		if _, err := f.links.FindByProvider(context.Background(), testProvider, "acme-1"); err == nil {
			t.Fatal("the conflict linked the provider account")
		}
		meta, err := f.pending.Get(context.Background(), conflictStashKey)
		if err != nil || meta.ProviderAccountID != "acme-1" {
			t.Fatalf("stash = %+v (%v), want the provider account parked for link-request", meta, err)
		}

		// The emailed proof completes the link, and the next native sign-in is
		// the holder's.
		req := csrfPair(f.Request(http.MethodPost, "/link-request", map[string]any{
			"email": body["email"], "provider": body["provider"],
		}))
		AssertStatus(t, f.Do(req), http.StatusOK)
		AssertStatus(t, f.Do(f.Request(http.MethodPost, "/link-verify", map[string]any{"token": f.lastDelivery(t).Token})), http.StatusOK)
		if entries := f.linkedAccountEntries(t, holderTokens.AccessToken); len(entries) != 1 {
			t.Fatalf("linkedAccounts = %v, want the one link-verify made", entries)
		}
		rec = f.native(t, issuer.token(t))
		AssertStatus(t, rec, http.StatusOK)
		if got := f.bearerUser(t, rec).ID; got != holder.ID {
			t.Fatalf("after the link the sign-in resolved %q, want the holder %q", got, holder.ID)
		}
	})

	t.Run("an explicit link policy links a verified address to its holder", func(t *testing.T) {
		policy := auth.DefaultOAuthProvisioning()
		policy.OnEmailMatch = auth.OAuthEmailMatchLink
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer, provisioning: &policy})
		holder, _ := f.Seed("oauth@example.com")
		rec := f.native(t, issuer.token(t))
		AssertStatus(t, rec, http.StatusOK)
		if got := f.bearerUser(t, rec).ID; got != holder.ID {
			t.Fatalf("session for %q, want the holder %q", got, holder.ID)
		}
	})

	t.Run("a reject policy refuses an address another account holds", func(t *testing.T) {
		policy := auth.DefaultOAuthProvisioning()
		policy.OnEmailMatch = auth.OAuthEmailMatchReject
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer, provisioning: &policy})
		f.Seed("oauth@example.com")
		AssertError(t, f.native(t, issuer.token(t)), http.StatusForbidden,
			auth.HTTPErrOAuthUserNotProvisioned.Message, auth.CodeOAuthUserNotProvisioned)
	})

	t.Run("RequireVerifiedEmail refuses an address the provider did not verify", func(t *testing.T) {
		policy := auth.DefaultOAuthProvisioning()
		policy.RequireVerifiedEmail = true
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer, provisioning: &policy})
		c := issuer.claims()
		c["email_verified"] = false
		AssertError(t, f.native(t, issuer.sign(t, c)), http.StatusForbidden,
			auth.HTTPErrOAuthEmailNotVerified.Message, auth.CodeOAuthEmailNotVerified)
		f.assertNoAccountFor(t, "oauth@example.com")

		// The string form Apple's tokens use counts as the claim.
		c = issuer.claims()
		c["email_verified"] = "true"
		AssertStatus(t, f.native(t, issuer.sign(t, c)), http.StatusOK)
	})

	t.Run("an account with a second factor gets the login challenge and no session", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		ctx := context.Background()
		user, _ := f.Seed("oauth@example.com")
		if err := f.users.UpdateTOTPSecret(ctx, user.ID, "t1", "JBSWY3DPEHPK3PXP", true); err != nil {
			t.Fatal(err)
		}
		if err := f.links.Save(ctx, auth.OAuthLinkedAccount{ID: "lnk_native_2fa", UserID: user.ID, Provider: testProvider, ProviderID: "acme-1", Email: "oauth@example.com", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		rec := f.native(t, issuer.token(t))
		AssertStatus(t, rec, http.StatusOK)
		AssertNoCookies(t, rec)
		body := Body(t, rec)
		AssertKeys(t, body, "requiresTwoFactor", "tempToken", "available2faMethods")
		temp, _ := body["tempToken"].(string)
		if body["requiresTwoFactor"] != true || temp == "" {
			t.Fatalf("challenge body = %v", body)
		}
		if _, err := f.Auth.Me(ctx, temp); err == nil {
			t.Error("the tempToken was accepted as an access token")
		}
	})

	// Native clients send no cookies, so the route is not CSRF-exempt: a
	// request that does carry an access-token cookie is checked like any other
	// cookie-authenticated unsafe request.
	t.Run("a cookie-authenticated request still needs the CSRF pair", func(t *testing.T) {
		issuer := newFakeIDTokenIssuer(t)
		f := newOAuthFixture(t, mount, fixtureOptions{native: issuer})
		_, tokens := f.Seed("someone@example.com")
		req := f.nativeRequest(t, testProvider, issuer.token(t), nativeRawNonce)
		req.AddCookie(&http.Cookie{Name: hostAccess, Value: tokens.AccessToken})
		rec := f.Do(req)
		AssertStatus(t, rec, http.StatusForbidden)
		f.assertNoAccountFor(t, "oauth@example.com")
	})
}

// respellSignatureTail flips the lowest bit of the signature's last base64url
// character. For an RSA-2048 signature (256 bytes) that bit carries no data.
func respellSignatureTail(t *testing.T, token string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := token[len(token)-1]
	idx := strings.IndexByte(alphabet, last)
	if idx < 0 {
		t.Fatalf("token does not end in a base64url character: %q", last)
	}
	return token[:len(token)-1] + string(alphabet[idx^1])
}

// respellSignatureNewline puts a line feed in the middle of the signature.
func respellSignatureNewline(t *testing.T, token string) string {
	t.Helper()
	dot := strings.LastIndexByte(token, '.')
	sig := token[dot+1:]
	return token[:dot+1] + sig[:len(sig)/2] + "\n" + sig[len(sig)/2:]
}

// assertSameSignature guards the re-spelling cases against testing nothing: the
// variant must differ from the token as a string and decode to the very same
// header, payload and signature bytes.
func assertSameSignature(t *testing.T, name, token, variant string) {
	t.Helper()
	if variant == token {
		t.Fatalf("%s: the variant is the token itself", name)
	}
	a, b := strings.Split(token, "."), strings.Split(variant, ".")
	if len(a) != 3 || len(b) != 3 || a[0] != b[0] || a[1] != b[1] {
		t.Fatalf("%s: the variant changes the signed part", name)
	}
	sa, errA := base64.RawURLEncoding.DecodeString(a[2])
	sb, errB := base64.RawURLEncoding.DecodeString(b[2])
	if errA != nil || errB != nil || string(sa) != string(sb) {
		t.Fatalf("%s: the variant's signature decodes differently (%v, %v)", name, errA, errB)
	}
}

// unsignedToken builds a three-part token with the given header and an empty
// signature: what an attacker sends to probe for alg confusion.
func unsignedToken(t *testing.T, header string, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "."
}
