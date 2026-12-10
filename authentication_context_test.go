package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func amrPayload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func amrOf(t *testing.T, token string) []string {
	t.Helper()
	raw, ok := amrPayload(t, token)[ClaimAMR].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, _ := v.(string)
		out = append(out, s)
	}
	return out
}

// TestAMR_PasswordLoginAndVerifier: a password-only session's access token
// carries amr ["pwd"] and auth_time, and Auth.VerifyAccess exposes both on the
// principal.
func TestAMR_PasswordLoginAndVerifier(t *testing.T) {
	ctx := context.Background()
	a, err := newTestAuth(WithSecret(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Register(ctx, RegisterInput{Email: "pwd@example.com", Password: "password1", TenantID: "t1"}); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Add(-time.Second)
	_, tokens, err := a.Login(ctx, LoginInput{Email: "pwd@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, tokens.AccessToken); !slices.Equal(got, []string{AMRPassword}) {
		t.Fatalf("amr = %v, want [pwd]", got)
	}
	if _, ok := amrPayload(t, tokens.RefreshToken)[ClaimAMR]; ok {
		t.Fatal("the refresh token carries amr; only access tokens do")
	}
	principal, err := a.VerifyAccess(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(principal.AuthMethods, []string{AMRPassword}) {
		t.Fatalf("VerifyAccess AuthMethods = %v, want [pwd]", principal.AuthMethods)
	}
	if principal.AuthTime.Before(before) || principal.AuthTime.After(time.Now().Add(time.Second)) {
		t.Fatalf("VerifyAccess AuthTime = %v, want about now", principal.AuthTime)
	}
	if !principal.HasAuthMethod(AMRPassword) || principal.HasAuthMethod(AMROTP) {
		t.Fatal("HasAuthMethod disagrees with AuthMethods")
	}
}

// TestAMR_UserFromRS256Claims: a remote issuer's amr and auth_time are read the
// same way; a malformed amr is dropped whole.
func TestAMR_UserFromRS256Claims(t *testing.T) {
	u := UserFromRS256Claims(map[string]any{"sub": "u1", "amr": []any{"pwd", "otp"}, "auth_time": float64(1700000000)})
	if !slices.Equal(u.AuthMethods, []string{"pwd", "otp"}) || u.AuthTime.Unix() != 1700000000 {
		t.Fatalf("got %v %v", u.AuthMethods, u.AuthTime)
	}
	u = UserFromRS256Claims(map[string]any{"sub": "u1", "amr": []any{"pwd", 3}, "auth_time": "soon"})
	if u.AuthMethods != nil || !u.AuthTime.IsZero() {
		t.Fatalf("malformed claims gave %v %v", u.AuthMethods, u.AuthTime)
	}
	u = UserFromRS256Claims(map[string]any{"sub": "u1", "amr": "pwd"})
	if u.AuthMethods != nil {
		t.Fatalf("a string amr gave %v", u.AuthMethods)
	}
}

// TestAMR_HookCannotSetIt: a claims hook cannot add, override or spell its way
// into amr or auth_time.
func TestAMR_HookCannotSetIt(t *testing.T) {
	ctx := context.Background()
	a, err := newTestAuth(WithSecret(testSecret), WithTokenClaimsBuilder(func(context.Context, User) (map[string]any, error) {
		return map[string]any{"amr": []string{"pwd", "otp", "hwk"}, "auth_time": 1}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	_, tokens, err := a.Register(ctx, RegisterInput{Email: "hook@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, tokens.AccessToken); !slices.Equal(got, []string{AMRPassword}) {
		t.Fatalf("amr = %v, want the session's [pwd]", got)
	}
	if at, _ := amrPayload(t, tokens.AccessToken)[ClaimAuthTime].(float64); at <= 1 {
		t.Fatalf("auth_time = %v, the hook's value survived", at)
	}
	if _, ok := amrPayload(t, tokens.RefreshToken)[ClaimAMR]; ok {
		t.Fatal("the hook's amr survived on the refresh token")
	}
	if _, err := UserFieldClaims(map[string]string{"amr": "FirstName"}); err == nil {
		t.Fatal("UserFieldClaims accepted the reserved name amr")
	}
}

// TestAMR_IssueTokensForUserClaimsNothing: a session opened on the caller's
// word carries no amr, rather than a guess, and still an auth_time.
func TestAMR_IssueTokensForUserClaimsNothing(t *testing.T) {
	ctx := context.Background()
	a, err := newTestAuth(WithSecret(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	user, _, err := a.Register(ctx, RegisterInput{Email: "trust@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	_, tokens, err := a.IssueTokensForUser(ctx, user.ID, "t1")
	if err != nil {
		t.Fatal(err)
	}
	claims := amrPayload(t, tokens.AccessToken)
	if _, ok := claims[ClaimAMR]; ok {
		t.Fatalf("amr = %v, want none", claims[ClaimAMR])
	}
	if _, ok := claims[ClaimAuthTime].(float64); !ok {
		t.Fatal("no auth_time")
	}
}

// TestAMR_TempTokenWithoutFirstFactor: a step-up token minted by the public
// IssueTempToken names no first factor, so completing it proves the code alone.
func TestAMR_TempTokenWithoutFirstFactor(t *testing.T) {
	ctx := context.Background()
	a, err := newTestAuth(WithSecret(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	user, tokens, err := a.Register(ctx, RegisterInput{Email: "bare@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	_ = tokens
	secret := mustSecret(t)
	if err := a.VerifyTOTPSetup(ctx, user.ID, "t1", secret, codeFor(t, secret, time.Now())); err != nil {
		t.Fatal(err)
	}
	temp, err := a.IssueTempToken(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := a.service.VerifyTempToken(temp)
	if err != nil {
		t.Fatal(err)
	}
	if subject.AuthMethods != nil {
		t.Fatalf("subject.AuthMethods = %v, want none", subject.AuthMethods)
	}
	_, out, err := a.CompleteTOTPChallenge(ctx, subject, codeFor(t, secret, time.Now().Add(TOTPPeriod)))
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMROTP}) {
		t.Fatalf("amr = %v, want [otp]", got)
	}
	// The legacy entry point proves the code alone as well.
	_, legacy, err := a.VerifyTOTP(ctx, user.ID, "t1", codeFor(t, secret, time.Now().Add(-TOTPPeriod)))
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, legacy.AccessToken); !slices.Equal(got, []string{AMROTP}) {
		t.Fatalf("VerifyTOTP amr = %v, want [otp]", got)
	}
}

// TestAMR_ForcedEnrolment: the session the forced enrolment opens after a
// password login carries amr [pwd otp].
func TestAMR_ForcedEnrolment(t *testing.T) {
	svc := enrolmentService(t, nil)
	ctx := context.Background()
	_, enrolmentToken := setupChallenge(t, svc, "forced@example.com")
	setup, err := svc.NewForcedTOTPEnrolment(ctx, enrolmentToken)
	if err != nil {
		t.Fatal(err)
	}
	_, tokens, err := svc.CompleteTOTPEnrolment(ctx, enrolmentToken, setup.Secret, codeFor(t, setup.Secret, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, tokens.AccessToken); !slices.Equal(got, []string{AMRPassword, AMROTP}) {
		t.Fatalf("amr = %v, want [pwd otp]", got)
	}
}

// TestAMR_MemorySessionStoreKeepsItsOwnCopy: the memory store does not share
// the slice with its caller.
func TestAMR_MemorySessionStoreKeepsItsOwnCopy(t *testing.T) {
	ctx := context.Background()
	store := NewMemorySessionStore()
	methods := []string{AMRPassword, AMROTP}
	if _, err := store.CreateSession(ctx, Session{ID: "s1", UserID: "u1", RefreshTokenHash: "h1", AuthMethods: methods, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	methods[1] = "x"
	got, err := store.GetSessionByID(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.AuthMethods, []string{AMRPassword, AMROTP}) {
		t.Fatalf("stored AuthMethods = %v", got.AuthMethods)
	}
}
