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
// second-factor method. A step-up check is then
// u.HasSecondFactor() && time.Since(u.AuthTime) <= window.
func (u User) HasSecondFactor() bool {
	if len(u.AuthMethods) < 2 {
		return false
	}
	for _, m := range u.AuthMethods[1:] {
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

// authContextClaims are the amr and auth_time claims of an access token minted
// for a session with these methods, opened at authTime. amr is left out when
// the session recorded no method, and auth_time when the session has no
// opening time (a row written by a store that dropped it).
func authContextClaims(methods []string, authTime time.Time) map[string]any {
	claims := map[string]any{}
	if len(methods) > 0 {
		claims[ClaimAMR] = slices.Clone(methods)
	}
	if !authTime.IsZero() {
		claims[ClaimAuthTime] = authTime.Unix()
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
