package wiretest

// POST <prefix>/register under WithEmailVerificationMode and
// WithSendVerificationOnRegister: strict refuses the new account's login with
// 403 EMAIL_NOT_VERIFIED, the registration mails the link with the request's
// link base and emailLang, and GET /verify-email with that link lets the
// account log in. Off, the registration mails nothing.

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"testing"

	auth "github.com/nik2208/awesome-go-auth"
)

type verificationOutbox struct {
	mu   sync.Mutex
	sent []auth.EmailVerificationDelivery
}

func (o *verificationOutbox) send(_ context.Context, d auth.EmailVerificationDelivery) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sent = append(o.sent, d)
	return nil
}

func (o *verificationOutbox) all() []auth.EmailVerificationDelivery {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]auth.EmailVerificationDelivery(nil), o.sent...)
}

func testRegisterVerification(t *testing.T, mount Mounter) {
	const site = "https://app.example"
	httpCfg := auth.DefaultHTTPConfig()

	t.Run("strict mails the link on register and refuses login until it is used", func(t *testing.T) {
		outbox := &verificationOutbox{}
		env := newEnv(t, mount, httpCfg,
			auth.WithSiteURLs(site),
			auth.WithEmailVerificationMode(auth.EmailVerificationModeStrict),
			auth.WithEmailVerificationSender(outbox.send),
			auth.WithSendVerificationOnRegister(true),
		)
		body := map[string]string{"email": "strict-wire@example.com", "password": "password1", "tenantId": "t1", "emailLang": "it"}
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/register", body)), http.StatusCreated)

		login := env.Do(env.Request(http.MethodPost, "/login", map[string]string{"email": "strict-wire@example.com", "password": "password1", "tenantId": "t1"}))
		AssertStatus(t, login, http.StatusForbidden)
		if code := Body(t, login)["code"]; code != auth.CodeEmailNotVerified {
			t.Fatalf("login code = %v, want %s", code, auth.CodeEmailNotVerified)
		}

		sent := outbox.all()
		if len(sent) != 1 {
			t.Fatalf("%d verification mails, want 1", len(sent))
		}
		if sent[0].LinkBase != httpCfg.LinkBase(site) || sent[0].Lang != "it" {
			t.Fatalf("mail link base %q lang %q, want %q and it", sent[0].LinkBase, sent[0].Lang, httpCfg.LinkBase(site))
		}
		verify := env.Do(env.Request(http.MethodGet, "/verify-email?token="+url.QueryEscape(sent[0].Token), nil))
		AssertStatus(t, verify, http.StatusOK)

		login = env.Do(env.Request(http.MethodPost, "/login", map[string]string{"email": "strict-wire@example.com", "password": "password1", "tenantId": "t1"}))
		AssertStatus(t, login, http.StatusOK)
	})

	t.Run("lazy lets the new account log in unverified", func(t *testing.T) {
		outbox := &verificationOutbox{}
		env := newEnv(t, mount, httpCfg,
			auth.WithEmailVerificationMode(auth.EmailVerificationModeLazy),
			auth.WithEmailVerificationSender(outbox.send),
			auth.WithSendVerificationOnRegister(true),
		)
		body := map[string]string{"email": "lazy-wire@example.com", "password": "password1", "tenantId": "t1"}
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/register", body)), http.StatusCreated)
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/login", body)), http.StatusOK)
		if got := len(outbox.all()); got != 1 {
			t.Fatalf("%d verification mails, want 1", got)
		}
	})

	t.Run("off by default: register mails nothing", func(t *testing.T) {
		outbox := &verificationOutbox{}
		env := newEnv(t, mount, httpCfg,
			auth.WithEmailVerificationMode(auth.EmailVerificationModeLazy),
			auth.WithEmailVerificationSender(outbox.send),
		)
		body := map[string]string{"email": "quiet-wire@example.com", "password": "password1", "tenantId": "t1"}
		AssertStatus(t, env.Do(env.Request(http.MethodPost, "/register", body)), http.StatusCreated)
		if got := len(outbox.all()); got != 0 {
			t.Fatalf("%d verification mails, want none", got)
		}
	})
}
