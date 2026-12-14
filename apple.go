package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// This file is Sign in with Apple: the apple provider preset, the ES256 client
// secret Apple authenticates a client with, the exchange of the authorization
// code a native sign-in may carry, and the revocation of the grant when the
// account is deleted. The reference has no Apple strategy; the deviation is
// registered as sign-in-with-apple-and-revocation-on-deletion (compatibility.go).
//
// Apple's REST API (developer.apple.com, "Sign in with Apple REST API"):
//
//   - GET  https://appleid.apple.com/auth/keys    the JWKS its id tokens are
//     signed with (RS256);
//   - POST https://appleid.apple.com/auth/token   form client_id,
//     client_secret, code, grant_type=authorization_code, and redirect_uri
//     only when the authorization request carried one; answers access_token,
//     refresh_token and id_token;
//   - POST https://appleid.apple.com/auth/revoke  form client_id,
//     client_secret, token, token_type_hint (refresh_token or access_token);
//     answers 200 with no body, also for a token that was already invalid.
//
// The client secret is a JWT signed ES256 with the developer's .p8 key: header
// alg ES256 and kid the key id; claims iss the team id, iat, exp at most
// 15777000 seconds (six months) later, aud https://appleid.apple.com and sub the
// client id — the App ID (bundle id) for a native app, the Services ID for the
// web. The client id of a code exchange and of a revocation must be the one the
// user's authorization was made with, which for a native sign-in is the
// verified id token's aud.
//
// What is deliberately not here yet: the browser redirect. Apple answers an
// authorization that asks for name or email with response_mode=form_post — an
// HTTP POST to the callback — and the callback is GET only, so the preset has
// no AuthURL and GET /oauth/apple answers "not configured". The web signs in
// through the native route instead: Sign in with Apple JS in popup mode hands
// the page the same id token and code an app gets.

// AppleIssuer is the iss of every Apple id token.
const AppleIssuer = "https://appleid.apple.com"

// Apple's REST endpoints.
const (
	appleJWKSURL   = "https://appleid.apple.com/auth/keys"
	appleTokenURL  = "https://appleid.apple.com/auth/token"
	appleRevokeURL = "https://appleid.apple.com/auth/revoke"
	// appleAudience is the aud of a client secret.
	appleAudience = "https://appleid.apple.com"
	// applePrivateRelayDomain is the domain of "Hide My Email" relay
	// addresses.
	applePrivateRelayDomain = "privaterelay.appleid.com"
)

// AppleClientSecretMaxTTL is the longest lifetime Apple accepts for a client
// secret: 15777000 seconds, six months.
const AppleClientSecretMaxTTL = 15777000 * time.Second

// DefaultAppleClientSecretTTL is the lifetime of a minted client secret when
// AppleClientSecret.TTL is zero. A secret is minted per request — signing is
// cheap and nothing has to be cached or rotated — so it only has to outlive
// the request it is sent with.
const DefaultAppleClientSecretTTL = 5 * time.Minute

// AppleClientSecret mints the ES256 client secrets Apple's token and revoke
// endpoints authenticate a client with. Build it with NewAppleClientSecret.
type AppleClientSecret struct {
	// TeamID is the 10-character Apple Developer Team ID, the secret's iss.
	TeamID string
	// KeyID is the 10-character id of the Sign in with Apple key, the
	// secret's kid.
	KeyID string
	// TTL is how long a minted secret is valid. Zero means
	// DefaultAppleClientSecretTTL; more than AppleClientSecretMaxTTL is
	// refused at Mint, because Apple refuses it.
	TTL time.Duration

	key *ecdsa.PrivateKey
	now func() time.Time
}

// NewAppleClientSecret parses the .p8 key Apple issues — a PEM "PRIVATE KEY"
// block holding a PKCS #8 P-256 key — and returns a minter for it. No error
// carries any part of the key.
func NewAppleClientSecret(teamID, keyID string, privateKeyPEM []byte) (*AppleClientSecret, error) {
	teamID, keyID = strings.TrimSpace(teamID), strings.TrimSpace(keyID)
	if teamID == "" {
		return nil, errors.New("auth: apple client secret: the team id is empty")
	}
	if keyID == "" {
		return nil, errors.New("auth: apple client secret: the key id is empty")
	}
	block, _ := pem.Decode(privateKeyPEM)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("auth: apple client secret: the key is not a PEM \"PRIVATE KEY\" block (the .p8 file Apple issues)")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("auth: apple client secret: the key is not a valid PKCS #8 private key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("auth: apple client secret: the key is not a P-256 EC key")
	}
	return &AppleClientSecret{TeamID: teamID, KeyID: keyID, key: key, now: time.Now}, nil
}

// Mint returns a client secret for the given client id: the bundle id for a
// native app's authorization, the Services ID for the web's.
func (s *AppleClientSecret) Mint(clientID string) (string, error) {
	if s == nil || s.key == nil {
		return "", errors.New("auth: apple client secret: no key (build it with NewAppleClientSecret)")
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return "", errors.New("auth: apple client secret: the client id is empty")
	}
	ttl := s.TTL
	if ttl == 0 {
		ttl = DefaultAppleClientSecretTTL
	}
	if ttl < 0 || ttl > AppleClientSecretMaxTTL {
		return "", fmt.Errorf("auth: apple client secret: lifetime %v is outside (0, %v]", ttl, AppleClientSecretMaxTTL)
	}
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	issued := now()
	header, err := json.Marshal(map[string]string{"alg": "ES256", "kid": s.KeyID})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": s.TeamID,
		"iat": issued.Unix(),
		"exp": issued.Add(ttl).Unix(),
		"aud": appleAudience,
		"sub": clientID,
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("auth: apple client secret: sign: %w", err)
	}
	// JWS ES256 is the raw 64-byte r||s (RFC 7518 §3.4), not the ASN.1 DER
	// that ecdsa.SignASN1 would produce.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ClientSecretFunc adapts Mint to OAuthProvider.ClientSecretFunc.
func (s *AppleClientSecret) ClientSecretFunc() func(ctx context.Context, clientID string) (string, error) {
	return func(_ context.Context, clientID string) (string, error) { return s.Mint(clientID) }
}

// AppleProvider builds the Sign in with Apple provider. clientID is the
// Services ID (the web's client id) and redirectURL the return URL registered
// for it; both are used only by a code exchange made under the Services ID.
// secret mints the client secrets; with nil, the id-token sign-in still works
// but the code exchange and the revocation fail.
//
// Native sign-in stays off until the deployment names NativeAudiences: the
// app's bundle id, and the Services ID when the web signs in with Sign in with
// Apple JS. The preset carries Apple's issuer, keys, token and revocation
// endpoints, so nothing else is needed. It has no AuthURL: see the file
// comment for why the browser redirect is not offered yet.
func AppleProvider(clientID, redirectURL string, secret *AppleClientSecret) OAuthProvider {
	p := OAuthProvider{
		Name:          "apple",
		ClientID:      clientID,
		RedirectURL:   redirectURL,
		TokenURL:      appleTokenURL,
		RevokeURL:     appleRevokeURL,
		Scopes:        []string{"name", "email"},
		NativeIssuers: []string{AppleIssuer},
		NativeJWKSURL: appleJWKSURL,
	}
	if secret != nil {
		p.ClientSecretFunc = secret.ClientSecretFunc()
	}
	return p
}

// clientSecretFor is the secret a request to the provider's token or revoke
// endpoint authenticates clientID with: minted when the provider mints them,
// the static ClientSecret otherwise.
func (p OAuthProvider) clientSecretFor(ctx context.Context, clientID string) (string, error) {
	if p.ClientSecretFunc != nil {
		return p.ClientSecretFunc(ctx, clientID)
	}
	return p.ClientSecret, nil
}

// isPrivateEmail reads is_private_email (a boolean or its string, as Apple
// sends either), and for an Apple token without the claim recognises a relay
// address by its domain.
func isPrivateEmail(claims map[string]any, email string) bool {
	if b := claimBool(claims["is_private_email"]); b != nil {
		return *b
	}
	iss, _ := claims["iss"].(string)
	return iss == AppleIssuer && strings.HasSuffix(strings.ToLower(email), "@"+applePrivateRelayDomain)
}

// maxNativeNameLength bounds each name part a native sign-in may carry, in
// runes. The value is what the person typed into Apple's sheet.
const maxNativeNameLength = 100

// cleanNativeName trims a name part, drops control and format characters and
// cuts it to maxNativeNameLength runes. It is stored, never interpreted, but a
// NUL or a bidi override has no business in a name.
func cleanNativeName(raw string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if n == maxNativeNameLength {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// nativeClientID is the client a verified id token was issued to: its aud,
// or, for a token naming several audiences, its azp (audienceAccepted has
// already required azp to be an accepted client then).
func nativeClientID(claims map[string]any) string {
	if aud, ok := claims["aud"].(string); ok {
		return aud
	}
	azp, _ := claims["azp"].(string)
	return azp
}

// maxAuthorizationCodeLength bounds the code before it is sent anywhere.
// Apple's codes are well under 100 characters.
const maxAuthorizationCodeLength = 1024

// exchangeNativeCode trades a native sign-in's authorization code for the
// provider's refresh token, under the client the id token was issued to. The
// id token the token endpoint answers with must verify under the provider's
// keys and name the same subject and client: a code issued to somebody else's
// sign-in must never put their grant on this account.
func (s *OAuthService) exchangeNativeCode(ctx context.Context, p OAuthProvider, clientID, subject, code string) (string, error) {
	if p.TokenURL == "" {
		return "", errors.New("auth: oauth provider has no token endpoint")
	}
	if len(code) > maxAuthorizationCodeLength {
		return "", errors.New("auth: authorization code too long")
	}
	secret, err := p.clientSecretFor(ctx, clientID)
	if err != nil {
		return "", fmt.Errorf("auth: client secret: %w", err)
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", clientID)
	form.Set("client_secret", secret)
	// Apple wants redirect_uri only when the authorization request carried
	// one. An app's authorization (bundle id) has none; the web's, made under
	// the Services ID with Sign in with Apple JS, carries the registered one.
	if clientID == p.ClientID && p.RedirectURL != "" {
		form.Set("redirect_uri", p.RedirectURL)
	}
	body, status, err := s.postForm(ctx, p.TokenURL, form)
	if err != nil {
		return "", err
	}
	if status >= 400 {
		return "", fmt.Errorf("auth: token endpoint answered %d%s", status, oauthErrorSuffix(body))
	}
	var tok struct {
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", errors.New("auth: token endpoint answered something that is not JSON")
	}
	if tok.RefreshToken == "" || tok.IDToken == "" {
		return "", errors.New("auth: token endpoint answered no refresh token or no id token")
	}
	claims, err := VerifyRS256(ctx, tok.IDToken, s.nativeKeys[p.Name], "")
	if err != nil {
		return "", fmt.Errorf("auth: the code's id token: %w", err)
	}
	if iss, _ := claims["iss"].(string); !containsExact(p.NativeIssuers, iss) {
		return "", errors.New("auth: the code's id token has a foreign issuer")
	}
	if !audienceAccepted(claims, []string{clientID}) {
		return "", errors.New("auth: the code's id token was issued to another client")
	}
	if sub, _ := claims["sub"].(string); sub != subject {
		return "", errors.New("auth: the code was issued for another subject")
	}
	return tok.RefreshToken, nil
}

// RevokeToken revokes a provider token at the provider's RevokeURL, as
// Auth.DeleteAccount does for a kept refresh token: client_id, the client
// secret for that client, the token and token_type_hint=refresh_token. A
// provider's 200 is success, including Apple's answer for a token that was
// already invalid. An embedder that erases accounts some other way calls it
// directly. No error carries the token.
func (s *OAuthService) RevokeToken(ctx context.Context, providerName, clientID, token string) error {
	if s == nil {
		return errors.New("auth: no oauth service")
	}
	p, ok := s.providers[providerName]
	if !ok {
		return fmt.Errorf("auth: unknown oauth provider %q", providerName)
	}
	if p.RevokeURL == "" {
		return fmt.Errorf("auth: oauth provider %q has no revocation endpoint", providerName)
	}
	if token == "" {
		return errors.New("auth: no token to revoke")
	}
	if clientID == "" {
		clientID = p.ClientID
	}
	secret, err := p.clientSecretFor(ctx, clientID)
	if err != nil {
		return fmt.Errorf("auth: client secret: %w", err)
	}
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", secret)
	form.Set("token", token)
	form.Set("token_type_hint", "refresh_token")
	body, status, err := s.postForm(ctx, p.RevokeURL, form)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("auth: revocation endpoint of %q answered %d%s", providerName, status, oauthErrorSuffix(body))
	}
	return nil
}

// postForm sends a form to a provider endpoint and returns at most 64 KiB of
// the answer. Transport errors name the endpoint's host only.
func (s *OAuthService) postForm(ctx context.Context, endpoint string, form url.Values) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, errors.New("auth: bad provider endpoint")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("auth: %s unreachable", req.URL.Host)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, fmt.Errorf("auth: read the answer of %s", req.URL.Host)
	}
	return body, resp.StatusCode, nil
}

// oauthErrorSuffix renders an OAuth error body's error code, which is safe to
// log, and nothing else of it.
func oauthErrorSuffix(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error == "" || len(e.Error) > 64 {
		return ""
	}
	for _, r := range e.Error {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return ""
		}
	}
	return " (" + e.Error + ")"
}

// ── the native route's refresh token, and the revocation ─────────────────────

// ErrNoRevocationToken is the OAuthRevokeFailure.Err of a link Auth.DeleteAccount
// could not revoke because no refresh token was ever kept for it: the provider
// has a RevokeURL, but every native sign-in of that account came without an
// authorizationCode, or every exchange failed (OAuthWiring.OnCodeExchangeError
// said so at the time). The grant stays alive at the provider.
// ErrLinkNotDeleted is the OAuthRevokeFailure.Err (wrapping the store's own
// error) of a provider link a deletion could not delete. The account is gone;
// the link, and any refresh token it kept, is still in the store. The grant
// itself has been revoked if it could be — that is reported separately.
var ErrLinkNotDeleted = errors.New("auth: the provider link could not be deleted")

var ErrNoRevocationToken = errors.New("auth: no refresh token was kept for this provider account, so its grant could not be revoked")

// keepRevocationToken exchanges a native sign-in's authorization code and
// writes the refresh token onto the provider account's link. A failure does
// not fail the sign-in — the id token has already proved who signed in — but
// it is reported to OAuthWiring.OnCodeExchangeError: a wrong team id, key id
// or key would otherwise be invisible until a deletion found nothing to revoke.
func (a *Auth) keepRevocationToken(ctx context.Context, wiring *OAuthWiring, p OAuthProvider, info OAuthUserInfo, userID, code string) bool {
	if p.RevokeURL == "" || strings.TrimSpace(code) == "" {
		return false
	}
	report := func(err error) bool {
		if wiring.OnCodeExchangeError != nil {
			wiring.OnCodeExchangeError(ctx, OAuthCodeExchangeFailure{UserID: userID, Provider: p.Name, ProviderAccountID: info.ProviderID, Err: err})
		}
		return false
	}
	clientID := nativeClientID(info.Raw)
	refresh, err := wiring.Service.exchangeNativeCode(ctx, p, clientID, info.ProviderID, strings.TrimSpace(code))
	if err != nil {
		return report(err)
	}
	link, err := wiring.LinkedAccounts.FindByProvider(ctx, p.Name, info.ProviderID)
	if err != nil || link.UserID != userID {
		return report(errors.New("auth: the provider account's link was not found after the sign-in"))
	}
	link.RevocationToken = refresh
	link.RevocationClientID = clientID
	if err := wiring.LinkedAccounts.Save(ctx, link); err != nil {
		return report(fmt.Errorf("auth: keep the refresh token on the link: %w", err))
	}
	return true
}

// DeleteAccount deletes the account (Service.DeleteAccount) and then, when
// OAuth is wired with a LinkedAccountStore, takes the account's provider links
// with it: every link is deleted, and each link that kept a refresh token for
// a provider with a RevokeURL is revoked there once, so the provider account
// can sign up again rather than resolving to an account that no longer exists.
//
// The links are read before the deletion and dealt with after it
// (settleProviderLinks). A revocation that fails, a link of such a provider
// that kept no token (ErrNoRevocationToken), a link that cannot be deleted
// (ErrLinkNotDeleted), or a store that cannot list the links, does not undo or
// fail the deletion: it is reported to OAuthWiring.OnRevokeError.
//
// The admin route DELETE <admin>/api/users/:id does the same with
// AdminOptions.DeleteUserRevokesProviderGrants.
func (a *Auth) DeleteAccount(ctx context.Context, in DeleteAccountInput) error {
	links := a.readAccountLinks(ctx, in.UserID)
	if err := a.service.DeleteAccount(ctx, in); err != nil {
		return err
	}
	a.settleProviderLinks(ctx, in.UserID, links)
	return nil
}

// accountLinks is a user's provider links as read before the user is deleted.
// wired is false when OAuth has no LinkedAccountStore, and then there is
// nothing to settle.
type accountLinks struct {
	wired bool
	links []OAuthLinkedAccount
	err   error
}

// readAccountLinks reads userID's provider links ahead of a deletion. It is
// read first because a user store may sweep the links with the user (the
// DynamoDB store of awesome-lambda-auth does), and the kept refresh tokens
// would go with them unrevoked.
func (a *Auth) readAccountLinks(ctx context.Context, userID string) accountLinks {
	if a.oauth == nil || a.oauth.LinkedAccounts == nil {
		return accountLinks{}
	}
	links, err := a.oauth.LinkedAccounts.ListForUser(ctx, userID)
	return accountLinks{wired: true, links: links, err: err}
}

// settleProviderLinks deals with a deleted user's provider links: each link is
// deleted first, so its token is not left at rest however the revocation
// goes, and then, for a provider with a RevokeURL, the grant it kept is
// revoked once from the copy read before the deletion. Nothing here fails the
// deletion; every shortfall is reported to OAuthWiring.OnRevokeError.
func (a *Auth) settleProviderLinks(ctx context.Context, userID string, read accountLinks) {
	if !read.wired {
		return
	}
	if read.err != nil {
		a.reportRevokeFailure(ctx, OAuthRevokeFailure{UserID: userID, Err: fmt.Errorf("auth: list linked accounts: %w", read.err)})
		return
	}
	for _, link := range read.links {
		if link.UserID != userID {
			continue
		}
		// A store whose DeleteUser swept the link already answers this as a
		// no-op (LinkedAccountStore: Delete of an id nothing holds).
		if err := a.oauth.LinkedAccounts.Delete(ctx, link.ID); err != nil {
			a.reportRevokeFailure(ctx, OAuthRevokeFailure{UserID: userID, Provider: link.Provider, ProviderAccountID: link.ProviderID,
				Err: fmt.Errorf("%w: %w", ErrLinkNotDeleted, err)})
		}
		if a.oauth.Service == nil {
			continue
		}
		p, ok := a.oauth.Service.providers[link.Provider]
		if !ok || p.RevokeURL == "" {
			continue
		}
		err := ErrNoRevocationToken
		if link.RevocationToken != "" {
			err = a.oauth.Service.RevokeToken(ctx, link.Provider, link.RevocationClientID, link.RevocationToken)
		}
		if err != nil {
			a.reportRevokeFailure(ctx, OAuthRevokeFailure{UserID: userID, Provider: link.Provider, ProviderAccountID: link.ProviderID, Err: err})
		}
	}
}

func (a *Auth) reportRevokeFailure(ctx context.Context, failure OAuthRevokeFailure) {
	if a.oauth != nil && a.oauth.OnRevokeError != nil {
		a.oauth.OnRevokeError(ctx, failure)
	}
}
