package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// This file is the native half of the OAuth group: POST
// <prefix>/oauth/{provider}/native, where an app that signed the person in
// with the platform's own SDK (Google Sign-In on Android, iOS and the web)
// hands over the provider's OpenID Connect id_token and receives this
// deployment's session — tokens in the body under X-Auth-Strategy: bearer, the
// cookies otherwise, exactly as POST /login answers.
//
// The reference has no such route: its social login is the browser redirect
// only (generic-oauth.strategy.ts), whose callback sets cookies and redirects,
// so a native app gets no bearer pair from it. The deviation is registered as
// oauth-native-id-token-sign-in (compatibility.go).
//
// What the route trusts, in order:
//
//  1. The token is an RS256 JWS signed by a key the provider publishes in its
//     JWKS (VerifyRS256 and JWKSClient, resource_server.go: alg pinned, kid
//     required, an unknown kid refetches once under the rotation rate limit).
//  2. iss is one of the provider's issuers, aud names one of the client ids
//     this deployment accepts (OAuthProvider.NativeAudiences) — and, when aud
//     lists several, azp is one of them as well — exp is present and in the
//     future, iat is not in the future, and sub is present.
//  3. The token's nonce claim is the lowercase hex SHA-256 of the raw nonce
//     the request carries. The app generates the raw nonce, gives the provider
//     only its hash and keeps the raw value to itself, so a token that leaks
//     without it — from a log, a crash report, another backend of the same
//     client id — cannot be exchanged. This is the shape Sign in with Apple
//     documents and the one the Firebase SDKs use, so the same client code
//     serves both providers.
//  4. The token is spent once: a hash of its signing input is recorded in the
//     PendingLinkStore until its own exp, and a second presentation is
//     refused, however its signature segment is spelled (nativeReplayKey).
//     The route therefore needs that store, as it needs the LinkedAccountStore.
//     A read of the record that fails with anything but not-found or expired
//     fails the sign-in closed. The interface offers no conditional write, so
//     the check is a read and then a write: two presentations of one token
//     racing each other can both pass.
//     Either needs the raw nonce as well as the token, so the race helps only
//     someone who already holds what the honest client holds. The token is
//     spent before the account is resolved: after a 409 conflict, or a refusal
//     by the provisioning policy, the app asks the provider for a fresh token.
//
// Only then is the identity resolved, by the very resolution the redirect
// callback uses (resolveCallbackUser under OAuthWiring.Provisioning): an
// existing (provider, sub) link signs that account in; an address another
// account holds is the account conflict under the default policy — answered
// 409 here rather than a redirect, and stashed for /link-request exactly as the
// callback stashes it — or a link or a refusal under the other two; an unknown
// identity is created when AutoCreate allows it. An account whose password
// login would be challenged is challenged here too, with POST /login's body.

// NativeIDTokenRoute is the path of the native sign-in route below the mount
// prefix, with the provider as its one parameter.
const NativeIDTokenRoute = "/oauth/{provider}/native"

// Error codes of the native route. None has a reference counterpart.
const (
	CodeIDTokenRequired          = "ID_TOKEN_REQUIRED"
	CodeNonceRequired            = "NONCE_REQUIRED"
	CodeOAuthIDTokenInvalid      = "OAUTH_ID_TOKEN_INVALID"
	CodeOAuthNonceMismatch       = "OAUTH_NONCE_MISMATCH"
	CodeOAuthIDTokenReplayed     = "OAUTH_ID_TOKEN_REPLAYED"
	CodeOAuthProviderUnavailable = "OAUTH_PROVIDER_UNAVAILABLE"
)

// The wire answers of the native route.
var (
	HTTPErrIDTokenRequired = HTTPError{Status: http.StatusBadRequest, Message: "idToken is required", Code: CodeIDTokenRequired}
	HTTPErrNonceRequired   = HTTPError{Status: http.StatusBadRequest, Message: "nonce is required", Code: CodeNonceRequired}
	// HTTPErrOAuthIDTokenInvalid is one answer for every refusal of the token
	// itself — signature, key, algorithm, issuer, audience, expiry, subject —
	// so the route does not tell a caller which check a forged token failed.
	HTTPErrOAuthIDTokenInvalid = HTTPError{Status: http.StatusUnauthorized, Message: "Invalid or expired ID token", Code: CodeOAuthIDTokenInvalid}
	// HTTPErrOAuthNonceMismatch is a token that verified but was not minted for
	// this request's nonce. It is told apart because it is the one refusal an
	// honest client causes by itself (a nonce hashed the wrong way, or the
	// wrong one sent), and it says nothing about the signature.
	HTTPErrOAuthNonceMismatch   = HTTPError{Status: http.StatusUnauthorized, Message: "ID token nonce does not match", Code: CodeOAuthNonceMismatch}
	HTTPErrOAuthIDTokenReplayed = HTTPError{Status: http.StatusUnauthorized, Message: "ID token has already been used", Code: CodeOAuthIDTokenReplayed}
	// HTTPErrOAuthProviderUnavailable is a JWKS the provider did not serve: a
	// transport error, a non-200 or a document that does not parse. It is this
	// server's upstream failing, not the caller's credential.
	HTTPErrOAuthProviderUnavailable = HTTPError{Status: http.StatusServiceUnavailable, Message: "OAuth provider keys are unavailable", Code: CodeOAuthProviderUnavailable}
)

var (
	errIDTokenRequired          = errors.New("auth: id token is required")
	errNonceRequired            = errors.New("auth: nonce is required")
	errOAuthIDTokenInvalid      = errors.New("auth: oauth id token is invalid")
	errOAuthNonceMismatch       = errors.New("auth: oauth id token nonce does not match")
	errOAuthIDTokenReplayed     = errors.New("auth: oauth id token has already been used")
	errOAuthProviderUnavailable = errors.New("auth: oauth provider keys are unavailable")
)

// The Google preset's native terms: the two issuer spellings Google documents
// for its id tokens, and its published signing keys.
const (
	googleJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"
)

var googleIssuers = []string{"https://accounts.google.com", "accounts.google.com"}

// Bounds on the request's raw nonce. 16 characters is the floor below which a
// client is not generating it at random; 512 keeps the value a nonce rather
// than a payload.
const (
	minNativeNonceLength = 16
	maxNativeNonceLength = 512
	// maxNativeIDTokenLength bounds the token before any decoding. A Google id
	// token is around 1.2 KB; 16 KiB is the credential-route body cap itself.
	maxNativeIDTokenLength = 16 << 10
)

// nativeClockSkew is how far in the future an iat may lie. exp gets no
// tolerance, as VerifyRS256 gives it none.
const nativeClockSkew = time.Minute

// nativeConfigured reports whether a provider accepts native sign-in: it names
// at least one audience. A provider without one answers the route with the
// "not configured" 404, whatever else it has.
func (p OAuthProvider) nativeConfigured() bool {
	return len(p.NativeAudiences) > 0
}

// validateNative is the construction-time check of a provider's native terms.
// A provider that names audiences must also name where its keys are and who
// issues its tokens; otherwise every token it is shown would be refused, and a
// deployment should learn that at start-up rather than at the first sign-in.
func (p OAuthProvider) validateNative() error {
	if !p.nativeConfigured() {
		return nil
	}
	for _, aud := range p.NativeAudiences {
		if strings.TrimSpace(aud) == "" {
			return errors.New("NativeAudiences holds an empty client id")
		}
	}
	if err := validateJWKSURL(p.NativeJWKSURL); err != nil {
		return fmt.Errorf("NativeJWKSURL: %s", strings.TrimPrefix(err.Error(), "auth: "))
	}
	if len(p.NativeIssuers) == 0 {
		return errors.New("NativeIssuers is empty, so no id token could ever verify")
	}
	for _, iss := range p.NativeIssuers {
		if strings.TrimSpace(iss) == "" {
			return errors.New("NativeIssuers holds an empty issuer")
		}
	}
	return nil
}

// nativeConfigError is a native-terms error recorded against its provider.
type nativeConfigError struct {
	provider string
	err      error
}

func (e nativeConfigError) Error() string {
	return fmt.Sprintf("auth: oauth provider %q: native sign-in: %s", e.provider, e.err)
}

func (e nativeConfigError) Unwrap() error { return e.err }

// verifyNativeIDToken checks an id token against the provider's native terms
// and the request's raw nonce, and maps its claims onto the profile the
// provisioning policy reads. It returns the token's expiry as well, which is
// how long the replay record has to live.
func (s *OAuthService) verifyNativeIDToken(ctx context.Context, providerName, idToken, rawNonce string) (OAuthUserInfo, time.Time, error) {
	p, ok := s.providers[providerName]
	if !ok || !p.nativeConfigured() {
		return OAuthUserInfo{}, time.Time{}, oauthNotConfiguredError{provider: providerName}
	}
	if err := s.nativeErrs[providerName]; err != nil {
		return OAuthUserInfo{}, time.Time{}, err
	}
	client := s.nativeKeys[providerName]
	claims, err := VerifyRS256(ctx, idToken, client, "")
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return OAuthUserInfo{}, time.Time{}, fmt.Errorf("%w: %v", errOAuthIDTokenInvalid, err)
		}
		// Not the token's fault: the keys could not be read at all.
		return OAuthUserInfo{}, time.Time{}, fmt.Errorf("%w: %v", errOAuthProviderUnavailable, err)
	}
	now := time.Now()
	exp, ok := numericClaim(claims, "exp")
	if !ok {
		// VerifyRS256 accepts a token without exp, as the reference does for
		// a resource server; a credential exchanged for a session must expire.
		return OAuthUserInfo{}, time.Time{}, fmt.Errorf("%w: no exp", errOAuthIDTokenInvalid)
	}
	if iat, ok := numericClaim(claims, "iat"); ok && time.Unix(iat, 0).After(now.Add(nativeClockSkew)) {
		return OAuthUserInfo{}, time.Time{}, fmt.Errorf("%w: iat in the future", errOAuthIDTokenInvalid)
	}
	if iss, _ := claims["iss"].(string); !containsExact(p.NativeIssuers, iss) {
		return OAuthUserInfo{}, time.Time{}, fmt.Errorf("%w: issuer %q", errOAuthIDTokenInvalid, iss)
	}
	if !audienceAccepted(claims, p.NativeAudiences) {
		return OAuthUserInfo{}, time.Time{}, fmt.Errorf("%w: audience", errOAuthIDTokenInvalid)
	}
	sub, _ := claims["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return OAuthUserInfo{}, time.Time{}, fmt.Errorf("%w: no sub", errOAuthIDTokenInvalid)
	}
	tokenNonce, _ := claims["nonce"].(string)
	if tokenNonce == "" || !secureEqual(tokenNonce, nativeNonceHash(rawNonce)) {
		return OAuthUserInfo{}, time.Time{}, errOAuthNonceMismatch
	}
	info := OAuthUserInfo{
		ProviderID:    sub,
		Provider:      p.Name,
		EmailVerified: claimBool(claims["email_verified"]),
		Raw:           claims,
	}
	info.Email, _ = claims["email"].(string)
	info.Name, _ = claims["name"].(string)
	info.AvatarURL, _ = claims["picture"].(string)
	info.IsPrivateEmail = isPrivateEmail(claims, info.Email)
	return info, time.Unix(exp, 0), nil
}

// nativeNonceHash is what the provider must have put in the token's nonce
// claim for a request carrying rawNonce: SHA-256, lowercase hex.
func nativeNonceHash(rawNonce string) string {
	sum := sha256.Sum256([]byte(rawNonce))
	return hex.EncodeToString(sum[:])
}

// audienceAccepted is the OpenID Connect Core §3.1.3.7 audience rule: aud, a
// string or an array of strings, must contain an accepted client id, and a
// token issued to several audiences must name an accepted one as azp too.
func audienceAccepted(claims map[string]any, accepted []string) bool {
	var auds []string
	switch v := claims["aud"].(type) {
	case string:
		auds = []string{v}
	case []any:
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return false
			}
			auds = append(auds, s)
		}
	default:
		return false
	}
	found := false
	for _, aud := range auds {
		if containsExact(accepted, aud) {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	if len(auds) > 1 {
		azp, _ := claims["azp"].(string)
		return containsExact(accepted, azp)
	}
	return true
}

// claimBool reads email_verified as a boolean or as the strings "true" and
// "false", the form Apple's id tokens use. Anything else is no claim at all.
func claimBool(v any) *bool {
	switch b := v.(type) {
	case bool:
		return &b
	case string:
		switch b {
		case "true":
			t := true
			return &t
		case "false":
			f := false
			return &f
		}
	}
	return nil
}

func containsExact(list []string, value string) bool {
	if value == "" {
		return false
	}
	for _, candidate := range list {
		if candidate == value {
			return true
		}
	}
	return false
}

// nativeReplayKey namespaces the spent-token records apart from the state
// nonces, the link tokens and the conflict stash. The token itself is never
// stored, only a hash.
//
// The hash is of the signing input, header.payload as presented, and not of the
// whole token. The signature segment can be spelled several ways that all
// decode to the same bytes and all verify: base64url decoding ignores the
// unused low bits of its last character (four of them for an RSA-2048
// signature) and skips CR and LF. Keyed on the whole string, each spelling
// would be a fresh token. The signing input cannot be re-spelled, because the
// signature is computed over exactly those bytes; and RS256 (PKCS #1 v1.5) is
// deterministic, so one signing input has one signature. Call it only on a
// token verifyNativeIDToken accepted, which has exactly three segments.
func nativeReplayKey(idToken string) string {
	signingInput := idToken
	if dot := strings.LastIndexByte(idToken, '.'); dot >= 0 {
		signingInput = idToken[:dot]
	}
	return "oauth-native-id-token:" + hashToken(signingInput)
}

// nativeTokenSpent reads the spent-token record. Only the store's not-found and
// expired answers mean "not spent": any other error means the store could not
// say, and the sign-in fails closed rather than letting a replay through.
func nativeTokenSpent(ctx context.Context, store PendingLinkStore, key string) (bool, error) {
	_, err := store.Get(ctx, key)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrPendingLinkNotFound), errors.Is(err, ErrPendingLinkExpired):
		return false, nil
	default:
		return false, fmt.Errorf("auth: read the native spent-token record: %w", err)
	}
}

// ── flow ─────────────────────────────────────────────────────────────────────

// OAuthNativeInput is POST <prefix>/oauth/{provider}/native.
type OAuthNativeInput struct {
	Provider string
	// IDToken is the provider's OpenID Connect id token, as its SDK returned
	// it.
	IDToken string
	// Nonce is the raw nonce whose SHA-256 (lowercase hex) the app gave the
	// provider when it asked for the token.
	Nonce string
	// AuthorizationCode is the single-use code the provider's SDK returned
	// beside the token (Sign in with Apple's authorizationCode). Optional. For
	// a provider with a RevokeURL the route exchanges it for the provider's
	// refresh token and keeps that on the linked account, so that deleting the
	// account can revoke the grant; for any other provider it is ignored.
	AuthorizationCode string
	// GivenName and FamilyName are the name the provider's SDK returned to
	// the app (Apple: only on the first authorization). Optional, trimmed and
	// bounded, and used only when the sign-in creates the account.
	GivenName  string
	FamilyName string
}

// OAuthNativeResult is the outcome of a native sign-in that resolved an
// account: a session, or — with Tokens zero — POST /login's second-factor
// challenge.
type OAuthNativeResult struct {
	User      User
	Tokens    AuthTokens
	Challenge *TwoFactorChallenge
	// RevocationTokenStored reports that the request's AuthorizationCode was
	// exchanged and the provider's refresh token is now on the linked account.
	// It is false when no code was sent, when the provider has no RevokeURL,
	// and when the exchange failed — which does not fail the sign-in: the id
	// token already proved the identity, and the next sign-in with a code
	// stores the token.
	RevocationTokenStored bool
}

// OAuthNative verifies a provider id token and signs its holder in. Failures
// map onto the wire through OAuthHTTPError, except the account conflict, which
// is *OAuthAccountConflictError and is answered by WriteOAuthNativeConflict.
func (a *Auth) OAuthNative(ctx context.Context, in OAuthNativeInput) (OAuthNativeResult, error) {
	wiring, err := a.requireProvider(in.Provider)
	if err != nil {
		return OAuthNativeResult{}, err
	}
	if p := wiring.Service.providers[in.Provider]; !p.nativeConfigured() {
		return OAuthNativeResult{}, oauthNotConfiguredError{provider: in.Provider}
	}
	// Both stores, unlike the callback: the replay record lives in the stash,
	// and a native sign-in that could be replayed for the life of the token is
	// not offered.
	if wiring.LinkedAccounts == nil || wiring.PendingLinks == nil {
		return OAuthNativeResult{}, errStoreNotConfigured
	}
	idToken := strings.TrimSpace(in.IDToken)
	if idToken == "" {
		return OAuthNativeResult{}, errIDTokenRequired
	}
	if in.Nonce == "" {
		return OAuthNativeResult{}, errNonceRequired
	}
	if len(idToken) > maxNativeIDTokenLength {
		return OAuthNativeResult{}, fmt.Errorf("%w: token too long", errOAuthIDTokenInvalid)
	}
	if n := len(in.Nonce); n < minNativeNonceLength || n > maxNativeNonceLength {
		return OAuthNativeResult{}, errOAuthNonceMismatch
	}
	info, expiresAt, err := wiring.Service.verifyNativeIDToken(ctx, in.Provider, idToken, in.Nonce)
	if err != nil {
		return OAuthNativeResult{}, err
	}
	info.GivenName = cleanNativeName(in.GivenName)
	info.FamilyName = cleanNativeName(in.FamilyName)

	// Spent once. The record outlives the token by nothing: once exp has
	// passed, the token is refused on its own.
	key := nativeReplayKey(idToken)
	spent, err := nativeTokenSpent(ctx, wiring.PendingLinks, key)
	if err != nil {
		return OAuthNativeResult{}, err
	}
	if spent {
		return OAuthNativeResult{}, errOAuthIDTokenReplayed
	}
	ttl := time.Until(expiresAt)
	if ttl < time.Second {
		ttl = time.Second
	}
	if err := wiring.PendingLinks.Save(ctx, key, OAuthPendingMeta{
		Provider:  in.Provider,
		TenantID:  wiring.TenantID,
		ExpiresAt: expiresAt,
	}, ttl); err != nil {
		return OAuthNativeResult{}, err
	}

	user, err := wiring.Service.resolveCallbackUser(ctx, a.service, wiring.LinkedAccounts, info, wiring.TenantID, "", wiring.provisioning())
	if err != nil {
		a.publishOAuthConflict(ctx, in.Provider, err)
		a.stashAccountConflict(ctx, wiring, in.Provider, wiring.TenantID, err)
		return OAuthNativeResult{}, err
	}
	// The provider's refresh token, for the revocation on account deletion
	// (apple.go). The link exists by now, whichever way the account was
	// resolved; a failed exchange leaves it without a token and the sign-in
	// goes on.
	stored := a.keepRevocationToken(ctx, wiring, wiring.Service.providers[in.Provider], info, user.ID, in.AuthorizationCode)
	if a.service.requiresTwoFactor(user) {
		// The body form of the challenge, as POST /login answers it: this
		// answer is a body, not a URL, so the enrolment token may travel in it.
		challenge, err := a.service.twoFactorChallenge(ctx, user, []string{AMROAuth})
		if err != nil {
			return OAuthNativeResult{}, err
		}
		return OAuthNativeResult{User: user, Challenge: challenge, RevocationTokenStored: stored}, nil
	}
	tokens, err := a.service.newSessionTokens(ctx, user, []string{AMROAuth})
	if err != nil {
		return OAuthNativeResult{}, err
	}
	// The callback's success event, with the provider resolved the same way;
	// a native sign-in redirects nowhere, so redirectTo is empty.
	a.service.publish(ctx, func() Event {
		provider := user.LoginProvider
		if provider == "" {
			provider = in.Provider
		}
		return Event{
			Name:      EventAuthOAuthSuccess,
			UserID:    user.ID,
			SessionID: a.service.sessionIDOf(tokens),
			Data:      map[string]any{"provider": provider, "redirectTo": ""},
		}
	})
	return OAuthNativeResult{User: user, Tokens: tokens, RevocationTokenStored: stored}, nil
}

type oauthNativeConflictBody struct {
	Message  string `json:"error"`
	Code     string `json:"code"`
	Provider string `json:"provider"`
	Email    string `json:"email,omitempty"`
}

// WriteOAuthNativeConflict answers an account conflict on the native route:
// 409 OAUTH_ACCOUNT_CONFLICT with the provider and the address, the two values
// the callback's /account-conflict redirect carries in its query. The conflict
// is stashed by then, so the app goes on exactly as the conflict page does:
// POST /link-request with that address and provider, then /link-verify with
// the emailed token.
func WriteOAuthNativeConflict(w http.ResponseWriter, conflict *OAuthAccountConflictError) {
	WriteJSON(w, http.StatusConflict, oauthNativeConflictBody{
		Message:  "An account with this email already exists",
		Code:     CodeOAuthAccountConflict,
		Provider: conflict.Provider,
		Email:    conflict.Email,
	})
}
