package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Sign in with Apple (TourismApp U1b): the apple preset, the ES256 client
// secret, the native route's authorization-code exchange and the revocation on
// account deletion. Apple itself is never called: fakeApple is an httptest
// server serving Apple's three REST endpoints — /auth/keys, /auth/token and
// /auth/revoke — and checking every client secret it is shown against the
// public half of a P-256 key generated for the run, as Apple checks it against
// the developer's .p8 key. The claim sets are the shape Apple documents for
// its identity tokens: iss https://appleid.apple.com, aud the bundle id or the
// Services ID, email_verified and is_private_email as the strings "true" and
// "false", a relay address at privaterelay.appleid.com.

const (
	appleTestTeamID    = "TEAM123456"
	appleTestKeyID     = "KEY1234567"
	appleTestBundleID  = "com.example.capsule"
	appleTestServiceID = "com.example.capsule.web"
	appleTestKid       = "apple-k1"
	appleTestNonce     = "raw-apple-nonce-0123456789abcdef"
	appleTestSub       = "001234.0123456789abcdef0123456789abcdef.1234"
	appleRelayEmail    = "q7xk2mz9pd@privaterelay.appleid.com"
)

var (
	appleKeysOnce sync.Once
	appleRSAKey   *rsa.PrivateKey
	appleECKey    *ecdsa.PrivateKey
)

func appleTestKeys(t *testing.T) (*rsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	appleKeysOnce.Do(func() {
		var err error
		if appleRSAKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if appleECKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
	})
	return appleRSAKey, appleECKey
}

// appleP8 renders the run's P-256 key the way Apple's .p8 download is
// encoded: PKCS #8, PEM "PRIVATE KEY".
func appleP8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// verifyES256 checks a client secret the way Apple's token and revoke
// endpoints do, and returns its header and claims.
func verifyES256(token string, pub *ecdsa.PublicKey) (map[string]any, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, errors.New("not a JWS")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, nil, errors.New("signature is not 64 raw bytes (r||s)")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, nil, errors.New("bad signature")
	}
	var header, claims map[string]any
	for i, out := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, nil, err
		}
	}
	return header, claims, nil
}

// fakeApple serves Apple's REST endpoints.
type fakeApple struct {
	t      *testing.T
	server *httptest.Server
	rsaKey *rsa.PrivateKey
	ecPub  *ecdsa.PublicKey

	mu sync.Mutex
	// tokenRequests and revokeRequests are the forms the endpoints received,
	// each already checked for a valid client secret.
	tokenRequests  []url.Values
	revokeRequests []url.Values
	// codes maps an authorization code to the subject and client it was
	// issued for; a code is single-use.
	codes map[string][2]string
	// tokenStatus and revokeStatus, when set, are answered instead.
	tokenStatus  int
	revokeStatus int
	// codeSub overrides the subject of the id token the token endpoint
	// returns, to play a code issued to somebody else.
	codeSub string
}

func newFakeApple(t *testing.T) *fakeApple {
	t.Helper()
	rsaKey, ecKey := appleTestKeys(t)
	f := &fakeApple{t: t, rsaKey: rsaKey, ecPub: &ecKey.PublicKey, codes: map[string][2]string{}}
	jwk, err := NewRSAJWK(&rsaKey.PublicKey, appleTestKid)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := json.Marshal(JWKS{Keys: []JWK{jwk}})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})
	mux.HandleFunc("POST /auth/token", f.token)
	mux.HandleFunc("POST /auth/revoke", f.revoke)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// clientAuthenticated is Apple's check of client_id and client_secret: an
// ES256 JWT under the developer's key id, issued by the team, for
// https://appleid.apple.com, about this very client id, not expired and not
// longer-lived than six months.
func (f *fakeApple) clientAuthenticated(form url.Values) error {
	header, claims, err := verifyES256(form.Get("client_secret"), f.ecPub)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	switch {
	case header["alg"] != "ES256" || header["kid"] != appleTestKeyID:
		return errors.New("header")
	case claims["iss"] != appleTestTeamID:
		return errors.New("iss")
	case claims["aud"] != "https://appleid.apple.com":
		return errors.New("aud")
	case claims["sub"] != form.Get("client_id") || form.Get("client_id") == "":
		return errors.New("sub is not the client id")
	case int64(exp) <= now || int64(iat) > now+60:
		return errors.New("time")
	case int64(exp)-int64(iat) > 15777000:
		return errors.New("longer than six months")
	}
	return nil
}

func (f *fakeApple) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenRequests = append(f.tokenRequests, r.PostForm)
	if f.tokenStatus != 0 {
		WriteJSON(w, f.tokenStatus, map[string]string{"error": "invalid_grant"})
		return
	}
	if err := f.clientAuthenticated(r.PostForm); err != nil {
		WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client", "detail": err.Error()})
		return
	}
	issued, ok := f.codes[r.PostForm.Get("code")]
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || issued[1] != r.PostForm.Get("client_id") {
		WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	delete(f.codes, r.PostForm.Get("code"))
	sub := issued[0]
	if f.codeSub != "" {
		sub = f.codeSub
	}
	now := time.Now()
	idToken, err := BuildRS256JWT(f.rsaKey, appleTestKid, map[string]any{
		"iss": AppleIssuer, "aud": issued[1], "sub": sub,
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"email": appleRelayEmail, "email_verified": "true", "is_private_email": "true",
	})
	if err != nil {
		f.t.Error(err)
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"access_token":  "apple-access-" + sub,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": "apple-refresh-" + r.PostForm.Get("code"),
		"id_token":      idToken,
	})
}

func (f *fakeApple) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeRequests = append(f.revokeRequests, r.PostForm)
	if f.revokeStatus != 0 {
		w.WriteHeader(f.revokeStatus)
		return
	}
	if err := f.clientAuthenticated(r.PostForm); err != nil {
		WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client", "detail": err.Error()})
		return
	}
	// 200 with no body, also for a token already invalid (Apple's contract).
	w.WriteHeader(http.StatusOK)
}

func (f *fakeApple) issueCode(sub, clientID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	code := "c" + hex.EncodeToString([]byte(sub + clientID))[:12] + randomHexForTest(f.t)
	f.codes[code] = [2]string{sub, clientID}
	return code
}

func (f *fakeApple) revokes() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.revokeRequests...)
}

func (f *fakeApple) tokens() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.tokenRequests...)
}

func randomHexForTest(t *testing.T) string {
	t.Helper()
	s, err := randomHex(8)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// claims is an identity token for a first sign-in from the iOS app.
func (f *fakeApple) claims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":              AppleIssuer,
		"aud":              appleTestBundleID,
		"sub":              appleTestSub,
		"iat":              now.Unix(),
		"exp":              now.Add(10 * time.Minute).Unix(),
		"nonce":            nativeNonceHash(appleTestNonce),
		"nonce_supported":  true,
		"c_hash":           randomHexForTest(f.t),
		"email":            "person@example.com",
		"email_verified":   "true",
		"is_private_email": "false",
		"auth_time":        now.Unix(),
		"real_user_status": 2,
	}
}

func (f *fakeApple) sign(claims map[string]any) string {
	f.t.Helper()
	token, err := BuildRS256JWT(f.rsaKey, appleTestKid, claims)
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

// provider is the apple preset with Apple's endpoints swapped for the fake's.
func (f *fakeApple) provider(t *testing.T) OAuthProvider {
	t.Helper()
	_, ecKey := appleTestKeys(t)
	secret, err := NewAppleClientSecret(appleTestTeamID, appleTestKeyID, appleP8(t, ecKey))
	if err != nil {
		t.Fatalf("NewAppleClientSecret: %v", err)
	}
	p := AppleProvider(appleTestServiceID, "https://api.example.com/auth/oauth/apple/callback", secret)
	p.NativeAudiences = []string{appleTestBundleID, appleTestServiceID}
	p.NativeJWKSURL = f.server.URL + "/auth/keys"
	p.TokenURL = f.server.URL + "/auth/token"
	p.RevokeURL = f.server.URL + "/auth/revoke"
	return p
}

type appleFixture struct {
	apple     *fakeApple
	auth      *Auth
	links     *MemoryLinkedAccounts
	pending   *MemoryPendingLinks
	failures  []OAuthRevokeFailure
	exchanges []OAuthCodeExchangeFailure
	mu        sync.Mutex
}

func newAppleFixture(t *testing.T, policy *OAuthProvisioning, extra ...OAuthProvider) *appleFixture {
	t.Helper()
	return newAppleFixtureWithLinks(t, policy, nil, extra...)
}

// newAppleFixtureWithLinks is newAppleFixture with the link store the wiring
// sees wrapped by wrap (nil: the memory store itself), so a test can make one
// of its methods fail. f.links stays the memory store underneath.
func newAppleFixtureWithLinks(t *testing.T, policy *OAuthProvisioning, wrap func(*MemoryLinkedAccounts) LinkedAccountStore, extra ...OAuthProvider) *appleFixture {
	t.Helper()
	f := &appleFixture{apple: newFakeApple(t), links: NewMemoryLinkedAccounts(), pending: NewMemoryPendingLinks()}
	var links LinkedAccountStore = f.links
	if wrap != nil {
		links = wrap(f.links)
	}
	providers := append([]OAuthProvider{f.apple.provider(t)}, extra...)
	svc, err := NewOAuthServiceWithConfig(providers...)
	if err != nil {
		t.Fatalf("NewOAuthServiceWithConfig: %v", err)
	}
	a, err := newTestAuth(WithOAuth(OAuthWiring{
		Service:        svc,
		LinkedAccounts: links,
		PendingLinks:   f.pending,
		SiteURL:        "https://app.example.com",
		TenantID:       "t1",
		Provisioning:   policy,
		OnRevokeError: func(_ context.Context, failure OAuthRevokeFailure) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.failures = append(f.failures, failure)
		},
		OnCodeExchangeError: func(_ context.Context, failure OAuthCodeExchangeFailure) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.exchanges = append(f.exchanges, failure)
		},
	}))
	if err != nil {
		t.Fatalf("newTestAuth: %v", err)
	}
	f.auth = a
	return f
}

func (f *appleFixture) signIn(t *testing.T, in OAuthNativeInput) OAuthNativeResult {
	t.Helper()
	if in.Provider == "" {
		in.Provider = "apple"
	}
	if in.Nonce == "" {
		in.Nonce = appleTestNonce
	}
	result, err := f.auth.OAuthNative(context.Background(), in)
	if err != nil {
		t.Fatalf("OAuthNative: %v", err)
	}
	if result.Tokens.AccessToken == "" {
		t.Fatalf("no session: %+v", result)
	}
	return result
}

func (f *appleFixture) appleLink(t *testing.T) OAuthLinkedAccount {
	t.Helper()
	link, err := f.links.FindByProvider(context.Background(), "apple", appleTestSub)
	if err != nil {
		t.Fatalf("no apple link: %v", err)
	}
	return link
}

func (f *appleFixture) exchangeFailures() []OAuthCodeExchangeFailure {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]OAuthCodeExchangeFailure(nil), f.exchanges...)
}

func (f *appleFixture) revokeFailures() []OAuthRevokeFailure {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]OAuthRevokeFailure(nil), f.failures...)
}

// ── the client secret ────────────────────────────────────────────────────────

func TestAppleClientSecretIsTheES256JWTAppleChecks(t *testing.T) {
	_, ecKey := appleTestKeys(t)
	secret, err := NewAppleClientSecret(appleTestTeamID, appleTestKeyID, appleP8(t, ecKey))
	if err != nil {
		t.Fatalf("NewAppleClientSecret: %v", err)
	}
	minted, err := secret.Mint(appleTestBundleID)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	header, claims, err := verifyES256(minted, &ecKey.PublicKey)
	if err != nil {
		t.Fatalf("the secret does not verify under the .p8 key's public half: %v", err)
	}
	if header["alg"] != "ES256" || header["kid"] != appleTestKeyID {
		t.Errorf("header = %v, want alg ES256 and the key id", header)
	}
	if claims["iss"] != appleTestTeamID || claims["aud"] != "https://appleid.apple.com" || claims["sub"] != appleTestBundleID {
		t.Errorf("claims = %v, want iss the team, aud Apple, sub the client id", claims)
	}
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	if d := time.Since(time.Unix(int64(iat), 0)); d < -time.Minute || d > time.Minute {
		t.Errorf("iat is %v away from now", d)
	}
	if life := time.Duration(exp-iat) * time.Second; life <= 0 || life > AppleClientSecretMaxTTL {
		t.Errorf("lifetime %v, want positive and at most six months", life)
	}

	// Each client gets its own secret: the bundle id and the Services ID are
	// two clients.
	web, err := secret.ClientSecretFunc()(context.Background(), appleTestServiceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, claims, _ := verifyES256(web, &ecKey.PublicKey); claims["sub"] != appleTestServiceID {
		t.Errorf("ClientSecretFunc minted sub %v, want the client it was asked for", claims["sub"])
	}

	secret.TTL = AppleClientSecretMaxTTL + time.Second
	if _, err := secret.Mint(appleTestBundleID); err == nil {
		t.Error("a lifetime over six months was minted; Apple refuses it")
	}
	secret.TTL = 0
	if _, err := secret.Mint(" "); err == nil {
		t.Error("an empty client id was minted")
	}
}

func TestAppleClientSecretRefusesWhatIsNotAP8Key(t *testing.T) {
	rsaKey, ecKey := appleTestKeys(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		team, key string
		pem       []byte
	}{
		"no team id":       {"", appleTestKeyID, appleP8(t, ecKey)},
		"no key id":        {appleTestTeamID, " ", appleP8(t, ecKey)},
		"not PEM":          {appleTestTeamID, appleTestKeyID, []byte("not a key")},
		"an RSA key":       {appleTestTeamID, appleTestKeyID, appleP8(t, rsaKey)},
		"a P-384 key":      {appleTestTeamID, appleTestKeyID, appleP8(t, p384)},
		"a certificate":    {appleTestTeamID, appleTestKeyID, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})},
		"truncated PKCS 8": {appleTestTeamID, appleTestKeyID, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x01}})},
	} {
		if _, err := NewAppleClientSecret(tc.team, tc.key, tc.pem); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "BEGIN") || strings.Contains(err.Error(), "MIG") {
			t.Errorf("%s: the error echoes key material: %v", name, err)
		}
	}
}

// ── the preset ───────────────────────────────────────────────────────────────

func TestAppleProviderCarriesApplesTerms(t *testing.T) {
	_, ecKey := appleTestKeys(t)
	secret, err := NewAppleClientSecret(appleTestTeamID, appleTestKeyID, appleP8(t, ecKey))
	if err != nil {
		t.Fatal(err)
	}
	p := AppleProvider(appleTestServiceID, "https://api.example.com/cb", secret)
	if p.Name != "apple" || p.ClientID != appleTestServiceID {
		t.Errorf("name/client = %q/%q", p.Name, p.ClientID)
	}
	if strings.Join(p.NativeIssuers, ",") != "https://appleid.apple.com" {
		t.Errorf("NativeIssuers = %v", p.NativeIssuers)
	}
	for field, got := range map[string]string{
		"NativeJWKSURL": p.NativeJWKSURL, "TokenURL": p.TokenURL, "RevokeURL": p.RevokeURL,
	} {
		want := map[string]string{
			"NativeJWKSURL": "https://appleid.apple.com/auth/keys",
			"TokenURL":      "https://appleid.apple.com/auth/token",
			"RevokeURL":     "https://appleid.apple.com/auth/revoke",
		}[field]
		if got != want {
			t.Errorf("%s = %q, want %q", field, got, want)
		}
	}
	if p.ClientSecretFunc == nil || p.ClientSecret != "" {
		t.Error("the preset must mint its client secret, not carry a static one")
	}
	// The redirect flow is not offered yet: Apple answers it with a form_post
	// to the callback, which this port serves as GET only.
	if p.AuthURL != "" {
		t.Errorf("AuthURL = %q, want none until the form_post callback exists", p.AuthURL)
	}
	if len(p.NativeAudiences) != 0 {
		t.Error("native sign-in must stay off until the deployment names its client ids")
	}
	p.NativeIssuers[0] = "changed"
	if AppleProvider("", "", nil).NativeIssuers[0] != AppleIssuer {
		t.Error("AppleProvider shares its issuer slice between calls")
	}
}

func TestAProviderWithoutAnAuthorizationURLOffersNoRedirect(t *testing.T) {
	svc := NewOAuthService(AppleProvider(appleTestServiceID, "https://api.example.com/cb", nil))
	_, err := svc.AuthorizeURLPKCE("apple", "state", "challenge")
	var notConfigured oauthNotConfiguredError
	if !errors.As(err, &notConfigured) {
		t.Fatalf("err = %v, want the provider answered as not configured", err)
	}
	if got := OAuthHTTPError(err).Status; got != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", got)
	}
}

// ── native sign-in with Apple's id token ─────────────────────────────────────

func TestAppleIDTokenSignsInAndCreatesTheAccount(t *testing.T) {
	f := newAppleFixture(t, nil)
	result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims())})
	if result.User.Email != "person@example.com" || !result.User.IsEmailVerified {
		t.Fatalf("user = %+v, want the token's address, verified (email_verified \"true\")", result.User)
	}
	if result.User.LoginProvider != "apple" {
		t.Errorf("LoginProvider = %q", result.User.LoginProvider)
	}
	if link := f.appleLink(t); link.UserID != result.User.ID || link.RevocationToken != "" {
		t.Fatalf("link = %+v, want bound and without a token (no code was sent)", link)
	}
	if result.RevocationTokenStored {
		t.Error("RevocationTokenStored without a code")
	}
	// The web's Services ID is an accepted audience too.
	c := f.apple.claims()
	c["aud"] = appleTestServiceID
	if again := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(c)}); again.User.ID != result.User.ID {
		t.Fatalf("the web sign-in resolved %q, want the linked %q", again.User.ID, result.User.ID)
	}
}

func TestApplePrivateRelayAddressIsAVerifiedAccountAddress(t *testing.T) {
	strict := OAuthProvisioning{AutoCreate: true, RequireVerifiedEmail: true, OnEmailMatch: OAuthEmailMatchConflict}
	for name, edit := range map[string]func(map[string]any){
		"claims as strings":  func(c map[string]any) {},
		"claims as booleans": func(c map[string]any) { c["email_verified"], c["is_private_email"] = true, true },
		"no is_private_email claim, relay domain": func(c map[string]any) {
			delete(c, "is_private_email")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAppleFixture(t, &strict)
			c := f.apple.claims()
			c["email"], c["is_private_email"] = appleRelayEmail, "true"
			edit(c)
			token := f.apple.sign(c)

			info, _, err := f.auth.oauth.Service.verifyNativeIDToken(context.Background(), "apple", token, appleTestNonce)
			if err != nil {
				t.Fatal(err)
			}
			if !info.IsPrivateEmail || info.EmailVerified == nil || !*info.EmailVerified {
				t.Fatalf("info = %+v, want a verified private relay address", info)
			}

			result := f.signIn(t, OAuthNativeInput{IDToken: token})
			if result.User.Email != appleRelayEmail || !result.User.IsEmailVerified {
				t.Fatalf("user = %+v, want the relay address as the verified account address", result.User)
			}
		})
	}
	t.Run("an ordinary address is not private", func(t *testing.T) {
		f := newAppleFixture(t, &strict)
		info, _, err := f.auth.oauth.Service.verifyNativeIDToken(context.Background(), "apple", f.apple.sign(f.apple.claims()), appleTestNonce)
		if err != nil || info.IsPrivateEmail {
			t.Fatalf("info = %+v (%v), want not private", info, err)
		}
	})
	t.Run("a relay address another account holds is still the conflict", func(t *testing.T) {
		f := newAppleFixture(t, &strict)
		if _, _, err := f.auth.Register(context.Background(), RegisterInput{Email: appleRelayEmail, Password: "password1", TenantID: "t1"}); err != nil {
			t.Fatal(err)
		}
		c := f.apple.claims()
		c["email"], c["is_private_email"] = appleRelayEmail, "true"
		_, err := f.auth.OAuthNative(context.Background(), OAuthNativeInput{Provider: "apple", IDToken: f.apple.sign(c), Nonce: appleTestNonce})
		if !errors.Is(err, ErrOAuthAccountConflict) {
			t.Fatalf("err = %v, want the account conflict", err)
		}
	})
}

func TestAppleNameFromTheFirstAuthorizationNamesTheNewAccountOnly(t *testing.T) {
	f := newAppleFixture(t, nil)
	first := f.signIn(t, OAuthNativeInput{
		IDToken:    f.apple.sign(f.apple.claims()),
		GivenName:  "  Anna\u0000 ",
		FamilyName: strings.Repeat("Rossi", 40),
	})
	if first.User.FirstName != "Anna" {
		t.Errorf("FirstName = %q, want trimmed and without control characters", first.User.FirstName)
	}
	if n := len([]rune(first.User.LastName)); n == 0 || n > maxNativeNameLength {
		t.Errorf("LastName has %d runes, want 1..%d", n, maxNativeNameLength)
	}
	second := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), GivenName: "Mallory"})
	if second.User.FirstName != "Anna" {
		t.Errorf("a later sign-in renamed the account to %q", second.User.FirstName)
	}
}

// ── the authorization code and the refresh token ─────────────────────────────

func TestAppleAuthorizationCodeKeepsTheRefreshTokenOnTheLink(t *testing.T) {
	t.Run("an app's code is exchanged under the bundle id, without redirect_uri", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})
		if !result.RevocationTokenStored {
			t.Fatal("RevocationTokenStored = false")
		}
		link := f.appleLink(t)
		if link.RevocationToken != "apple-refresh-"+code || link.RevocationClientID != appleTestBundleID {
			t.Fatalf("link = %+v, want the refresh token and the bundle id", link)
		}
		reqs := f.apple.tokens()
		if len(reqs) != 1 {
			t.Fatalf("%d token requests, want 1", len(reqs))
		}
		if reqs[0].Has("redirect_uri") || reqs[0].Has("code_verifier") {
			t.Errorf("token request %v carries a redirect_uri or verifier the app's authorization had none of", reqs[0])
		}
	})
	t.Run("the web's code is exchanged under the Services ID, with its redirect_uri", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		c := f.apple.claims()
		c["aud"] = appleTestServiceID
		code := f.apple.issueCode(appleTestSub, appleTestServiceID)
		if !f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(c), AuthorizationCode: code}).RevocationTokenStored {
			t.Fatal("RevocationTokenStored = false")
		}
		if got := f.apple.tokens()[0].Get("redirect_uri"); got != "https://api.example.com/auth/oauth/apple/callback" {
			t.Errorf("redirect_uri = %q, want the provider's", got)
		}
		if link := f.appleLink(t); link.RevocationClientID != appleTestServiceID {
			t.Errorf("RevocationClientID = %q", link.RevocationClientID)
		}
	})
	t.Run("a refused code does not fail the sign-in and stores nothing", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		f.apple.tokenStatus = http.StatusBadRequest
		result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: "spent"})
		if result.RevocationTokenStored || f.appleLink(t).RevocationToken != "" {
			t.Fatal("a refused exchange stored a token")
		}
		// Reported, so a wrong team id, key id or key is not invisible; the
		// report carries neither the code nor any token.
		got := f.exchangeFailures()
		if len(got) != 1 || got[0].Provider != "apple" || got[0].ProviderAccountID != appleTestSub || got[0].UserID != result.User.ID || got[0].Err == nil {
			t.Fatalf("exchange failures = %+v, want one naming the apple sign-in", got)
		}
		if strings.Contains(got[0].Err.Error(), "spent") {
			t.Fatalf("the failure carries the code: %v", got[0].Err)
		}
	})
	t.Run("a code issued to somebody else is not kept", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		f.apple.codeSub = "000999.someone-else"
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})
		if result.RevocationTokenStored || f.appleLink(t).RevocationToken != "" {
			t.Fatal("a refresh token for another subject was bound to this account")
		}
		if n := len(f.exchangeFailures()); n != 1 {
			t.Fatalf("%d exchange failures reported, want 1", n)
		}
	})
	t.Run("a later sign-in without a code keeps the token", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})
		f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims())})
		if f.appleLink(t).RevocationToken != "apple-refresh-"+code {
			t.Fatal("the token was lost on a later sign-in")
		}
	})
	t.Run("the token never reaches GET /linked-accounts", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		code := f.apple.issueCode(appleTestSub, appleTestBundleID)
		result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})
		listed, err := f.auth.ListLinkedAccounts(context.Background(), result.User.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(listed)
		if strings.Contains(string(raw), "apple-refresh-") || strings.Contains(strings.ToLower(string(raw)), "revocation") {
			t.Fatalf("GET /linked-accounts projects the token: %s", raw)
		}
	})
}

// ── revocation on account deletion ───────────────────────────────────────────

func TestDeletingTheAccountRevokesTheAppleGrantOnce(t *testing.T) {
	f := newAppleFixture(t, nil)
	code := f.apple.issueCode(appleTestSub, appleTestBundleID)
	result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})

	if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: result.User.ID, TenantID: "t1"}); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	revokes := f.apple.revokes()
	if len(revokes) != 1 {
		t.Fatalf("revoke endpoint called %d times, want exactly once", len(revokes))
	}
	got := revokes[0]
	if got.Get("token") != "apple-refresh-"+code || got.Get("token_type_hint") != "refresh_token" || got.Get("client_id") != appleTestBundleID {
		t.Fatalf("revoke form = %v, want the kept refresh token under the bundle id", got)
	}
	if err := f.apple.clientAuthenticated(got); err != nil {
		t.Fatalf("the revocation's client secret would be refused: %v", err)
	}
	if failures := f.revokeFailures(); len(failures) != 0 {
		t.Fatalf("failures = %+v", failures)
	}
	// The links go with the account, so the provider account can sign up
	// again instead of resolving to a user that no longer exists.
	if _, err := f.links.FindByProvider(context.Background(), "apple", appleTestSub); err == nil {
		t.Fatal("the apple link survived the deletion")
	}
	again := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims())})
	if again.User.ID == result.User.ID {
		t.Fatal("the deleted account signed in again")
	}
}

func TestDeletionRevokesNothingThatWasNotKept(t *testing.T) {
	t.Run("an apple link without a token", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims())})
		if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: result.User.ID, TenantID: "t1"}); err != nil {
			t.Fatal(err)
		}
		if n := len(f.apple.revokes()); n != 0 {
			t.Fatalf("revoke called %d times, want 0", n)
		}
		// Nothing to revoke is said out loud: the grant stays alive at Apple.
		failures := f.revokeFailures()
		if len(failures) != 1 || !errors.Is(failures[0].Err, ErrNoRevocationToken) || failures[0].ProviderAccountID != appleTestSub {
			t.Fatalf("failures = %+v, want one ErrNoRevocationToken for the apple link", failures)
		}
		if _, err := f.links.FindByProvider(context.Background(), "apple", appleTestSub); err == nil {
			t.Fatal("the link survived the deletion")
		}
	})
	t.Run("an account with no provider at all", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		user, _, err := f.auth.Register(context.Background(), RegisterInput{Email: "plain@example.com", Password: "password1", TenantID: "t1"})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: user.ID, TenantID: "t1"}); err != nil {
			t.Fatal(err)
		}
		if n := len(f.apple.revokes()); n != 0 {
			t.Fatalf("revoke called %d times, want 0", n)
		}
		if failures := f.revokeFailures(); len(failures) != 0 {
			t.Fatalf("failures = %+v, want none: there was no grant to revoke", failures)
		}
	})
	t.Run("a provider without a revocation endpoint", func(t *testing.T) {
		f := newAppleFixture(t, nil)
		user, _, err := f.auth.Register(context.Background(), RegisterInput{Email: "g@example.com", Password: "password1", TenantID: "t1"})
		if err != nil {
			t.Fatal(err)
		}
		_ = f.links.Save(context.Background(), OAuthLinkedAccount{ID: "lnk_g", UserID: user.ID, Provider: "acme", ProviderID: "g-1", RevocationToken: "stray"})
		if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: user.ID, TenantID: "t1"}); err != nil {
			t.Fatal(err)
		}
		if n := len(f.apple.revokes()); n != 0 {
			t.Fatalf("revoke called %d times, want 0", n)
		}
		if failures := f.revokeFailures(); len(failures) != 0 {
			t.Fatalf("failures = %+v, want none: there was no grant to revoke", failures)
		}
	})
}

func TestARevocationFailureDoesNotUndoTheDeletion(t *testing.T) {
	f := newAppleFixture(t, nil)
	f.apple.revokeStatus = http.StatusServiceUnavailable
	code := f.apple.issueCode(appleTestSub, appleTestBundleID)
	result := f.signIn(t, OAuthNativeInput{IDToken: f.apple.sign(f.apple.claims()), AuthorizationCode: code})

	if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: result.User.ID, TenantID: "t1"}); err != nil {
		t.Fatalf("DeleteAccount = %v, want the deletion to stand", err)
	}
	if n := len(f.apple.revokes()); n != 1 {
		t.Fatalf("revoke attempted %d times, want once", n)
	}
	failures := f.revokeFailures()
	if len(failures) != 1 || failures[0].Provider != "apple" || failures[0].UserID != result.User.ID ||
		failures[0].ProviderAccountID != appleTestSub || failures[0].Err == nil {
		t.Fatalf("failures = %+v, want one naming the apple grant", failures)
	}
	if strings.Contains(failures[0].Err.Error(), "apple-refresh-") {
		t.Fatalf("the failure carries the token: %v", failures[0].Err)
	}
	if _, err := f.auth.service.users.GetUserByID(context.Background(), result.User.ID, "t1"); err == nil {
		t.Fatal("the account survived")
	}
}

func TestRevokeTokenRefusesWhatItCannotRevoke(t *testing.T) {
	f := newAppleFixture(t, nil, OAuthProvider{Name: "acme", ClientID: "c", ClientSecret: "s"})
	svc := f.auth.oauth.Service
	if err := svc.RevokeToken(context.Background(), "nobody", "c", "t"); err == nil {
		t.Error("an unknown provider revoked")
	}
	if err := svc.RevokeToken(context.Background(), "acme", "c", "t"); err == nil {
		t.Error("a provider without RevokeURL revoked")
	}
	if err := svc.RevokeToken(context.Background(), "apple", appleTestBundleID, ""); err == nil {
		t.Error("an empty token revoked")
	}
	if err := svc.RevokeToken(context.Background(), "apple", appleTestBundleID, "tok"); err != nil {
		t.Errorf("a valid revocation failed: %v", err)
	}
}
