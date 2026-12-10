package auth

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// challengeSubject mints a step-up token that records a password first factor
// and verifies it, as the adapters do before completing a challenge.
func challengeSubject(t *testing.T, svc *Service, user User) TempTokenSubject {
	t.Helper()
	temp, err := svc.issueTempToken(context.Background(), user, []string{AMRPassword})
	if err != nil {
		t.Fatal(err)
	}
	subject, err := svc.VerifyTempToken(temp)
	if err != nil {
		t.Fatal(err)
	}
	return subject
}

// TestAMR_CompleteSMSChallenge: the first factor of an SMS second factor comes
// from a verified step-up subject only. VerifySMSCode, which takes no subject,
// proves the code alone.
func TestAMR_CompleteSMSChallenge(t *testing.T) {
	svc := testService(t)
	ctx := context.Background()
	user, _, err := svc.Register(ctx, RegisterInput{Email: "sms-amr@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	mu := svc.users.(*MemoryUserStore)
	mu.mu.Lock()
	u := mu.byID[user.ID]
	u.PhoneNumber = "+390000000000"
	mu.byID[user.ID] = u
	mu.mu.Unlock()

	subject := challengeSubject(t, svc, user)
	code, err := svc.SendSMSCode(ctx, SMSCodeSendInput{UserID: user.ID, TenantID: user.TenantID})
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := svc.CompleteSMSChallenge(ctx, subject, code)
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMRPassword, AMRSMS}) {
		t.Fatalf("CompleteSMSChallenge amr = %v, want [pwd sms]", got)
	}

	code, err = svc.SendSMSCode(ctx, SMSCodeSendInput{UserID: user.ID, TenantID: user.TenantID})
	if err != nil {
		t.Fatal(err)
	}
	_, direct, err := svc.VerifySMSCode(ctx, SMSCodeVerifyInput{UserID: user.ID, TenantID: user.TenantID, Code: code})
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, direct.AccessToken); !slices.Equal(got, []string{AMRSMS}) {
		t.Fatalf("VerifySMSCode amr = %v, want [sms]", got)
	}
}

// TestAMR_CompleteMagicLinkChallenge: the same for a magic link as the second
// factor; a link that belongs to another user is refused before any session.
func TestAMR_CompleteMagicLinkChallenge(t *testing.T) {
	svc := testService(t)
	ctx := context.Background()
	user, _, err := svc.Register(ctx, RegisterInput{Email: "ml-amr@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := svc.Register(ctx, RegisterInput{Email: "ml-other@example.com", Password: "password1", TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	subject := challengeSubject(t, svc, user)

	link, err := svc.SendMagicLink(ctx, MagicLinkSendInput{Email: user.Email, TenantID: user.TenantID})
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := svc.CompleteMagicLinkChallenge(ctx, subject, link)
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, out.AccessToken); !slices.Equal(got, []string{AMRPassword, AMREmail}) {
		t.Fatalf("CompleteMagicLinkChallenge amr = %v, want [pwd email]", got)
	}

	foreign, err := svc.SendMagicLink(ctx, MagicLinkSendInput{Email: other.Email, TenantID: other.TenantID})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.CompleteMagicLinkChallenge(ctx, subject, foreign); !errors.Is(err, ErrMagicLinkOwnerMismatch) {
		t.Fatalf("foreign link: err = %v, want ErrMagicLinkOwnerMismatch", err)
	}

	link, err = svc.SendMagicLink(ctx, MagicLinkSendInput{Email: user.Email, TenantID: user.TenantID})
	if err != nil {
		t.Fatal(err)
	}
	_, direct, err := svc.VerifyMagicLinkForUser(ctx, MagicLinkVerifyInput{Token: link}, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := amrOf(t, direct.AccessToken); !slices.Equal(got, []string{AMREmail}) {
		t.Fatalf("VerifyMagicLinkForUser amr = %v, want [email]", got)
	}
}
