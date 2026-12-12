package auth

import (
	"context"
	"slices"
	"time"
)

// Authentication methods (RFC 8176 "amr" values) a session records at the
// moment it opens, and the access-token claims that carry them.
//
// AMRPassword, AMROTP and AMRSMS are RFC 8176 registered values. AMREmail (a
// one-time link sent to the account's address) and AMROAuth (an external
// identity provider's sign-in) have no registered value; RFC 8176 §2 allows
// values outside the registry, and these two are spelled the way this port's
// login methods are.
const (
	AMRPassword = "pwd"
	AMROTP      = "otp"
	AMRSMS      = "sms"
	AMREmail    = "email"
	AMROAuth    = "oauth"

	// ClaimAMR is the access-token claim holding the session's methods, a JSON
	// array of strings in the order they were presented (OIDC Core §2).
	ClaimAMR = "amr"
	// ClaimAuthTime is when the session opened — when its user authenticated —
	// as a NumericDate (OIDC Core §2). A refresh does not move it.
	ClaimAuthTime = "auth_time"
	// ClaimMFAAt is when the session last presented a second factor, as a
	// NumericDate: at the login that opened it, when a second factor completed
	// the challenge, or at POST <prefix>/2fa/step-up since. It is absent when
	// the session never presented one, and a refresh does not move it. It is
	// this library's own claim; no registry defines one.
	ClaimMFAAt = "mfa_at"
)

// secondFactorMethods are the methods that, after a first one, make a session
// multi-factor. AMREmail counts only as a second step (magic link in mode
// 2fa): on its own it is the first.
var secondFactorMethods = []string{AMROTP, AMRSMS, AMREmail}

// HasAuthMethod reports whether the verified principal's session presented
// method. It is false on a user read from a store, which records no
// authentication.
func (u User) HasAuthMethod(method string) bool {
	return slices.Contains(u.AuthMethods, method)
}

// HasSecondFactor reports whether the principal's session presented a second
// factor after a first one: amr has at least two methods and one of them is a
// second-factor method. It says nothing about when: a check for a recent
// second factor reads MFAAt, which the login and POST <prefix>/2fa/step-up set
// and nothing else moves —
// u.HasSecondFactor() && !u.MFAAt.IsZero() && time.Since(u.MFAAt) <= window.
func (u User) HasSecondFactor() bool {
	return hasSecondFactor(u.AuthMethods)
}

// hasSecondFactor is User.HasSecondFactor on a method list. A session opened
// with such a list records its opening as its MFAAt.
func hasSecondFactor(methods []string) bool {
	if len(methods) < 2 {
		return false
	}
	for _, m := range methods[1:] {
		if slices.Contains(secondFactorMethods, m) {
			return true
		}
	}
	return false
}

// withMethod returns first followed by method, as a new slice, without
// repeating a method already present.
func withMethod(first []string, method string) []string {
	out := make([]string, 0, len(first)+1)
	for _, m := range first {
		if m != "" && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	if !slices.Contains(out, method) {
		out = append(out, method)
	}
	return out
}

// methodsOf copies a method list, nil when empty.
func methodsOf(methods []string) []string {
	if len(methods) == 0 {
		return nil
	}
	return slices.Clone(methods)
}

// sessionAuthClaims are the amr, auth_time and mfa_at claims of an access
// token minted for session. Every access token this library mints for a
// session takes them from here — the login, a refresh, the IdP refresh grant
// and POST <prefix>/2fa/step-up — so none of the three can be carried on one
// path and dropped on another. amr is left out when the session recorded no
// method, auth_time when it has no opening time (a row written by a store
// that dropped it), and mfa_at when it never presented a second factor.
func sessionAuthClaims(session Session) map[string]any {
	claims := map[string]any{}
	if len(session.AuthMethods) > 0 {
		claims[ClaimAMR] = slices.Clone(session.AuthMethods)
	}
	if !session.CreatedAt.IsZero() {
		claims[ClaimAuthTime] = session.CreatedAt.Unix()
	}
	if session.MFAAt != nil && !session.MFAAt.IsZero() {
		claims[ClaimMFAAt] = session.MFAAt.Unix()
	}
	return claims
}

// challengeClaims is the extra claim of a step-up or enrolment token: the first
// factor its challenge followed, or nothing.
func challengeClaims(first []string) map[string]any {
	if len(first) == 0 {
		return nil
	}
	return map[string]any{ClaimAMR: slices.Clone(first)}
}

// CompleteTOTPChallenge spends a TOTP code against a verified step-up token's
// subject and opens the session: POST <prefix>/2fa/verify. The session's amr is
// the subject's first factor followed by AMROTP — ["pwd","otp"] after a
// password login.
func (s *Service) CompleteTOTPChallenge(ctx context.Context, subject TempTokenSubject, code string) (User, AuthTokens, error) {
	return s.verifyTOTP(ctx, subject.UserID, subject.TenantID, code, withMethod(subject.AuthMethods, AMROTP))
}

// CompleteTOTPChallenge delegates to Service.CompleteTOTPChallenge.
func (a *Auth) CompleteTOTPChallenge(ctx context.Context, subject TempTokenSubject, code string) (User, AuthTokens, error) {
	return a.service.CompleteTOTPChallenge(ctx, subject, code)
}

// claimStrings reads a JSON array of strings, as encoding/json decodes one into
// map[string]any. Anything else — absent, not an array, empty, an array holding
// a non-string — is nil: an amr is read whole or not at all.
func claimStrings(value any) []string {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	return out
}

// claimNumericDate reads a JWT NumericDate (seconds since the epoch) as
// encoding/json decodes a number into map[string]any. Anything else is the
// zero time.
func claimNumericDate(value any) time.Time {
	seconds, ok := value.(float64)
	if !ok || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(seconds), 0)
}
