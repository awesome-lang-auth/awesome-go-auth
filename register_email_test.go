package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRegistrableEmail(t *testing.T) {
	long := strings.Repeat("a", 64)
	for _, ok := range []string{
		"a@b.it", "mario.rossi@example.com", "o'neil+tag@sub.example.co.uk", "e2e@example.invalid", "x_1@a-b.example",
		"utente@città.it", "x@xn--citt-3na.it", long + "@example.com", "1@1.it",
	} {
		if !registrableEmail(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{
		"mario", "mario@", "@example.com", "mario@gmail", "mario@@example.com", "mario@example..com", "mario@.example.com",
		"mario@example.com.", "mario rossi@example.com", "mario@exa mple.com", "mario,anna@example.com", "a@b.it,c@d.it",
		"mario <mario@example.com>", "mario@-example.com", "mario@example-.com", "mario@exam_ple.com", "mario@[127.0.0.1]",
		"mario@example.com\r\nbcc:x@y.it", ".mario@example.com", "mario.@example.com", "ma..rio@example.com",
		long + "a@example.com", "a@" + strings.Repeat("b", 64) + ".com", "a@" + strings.Repeat("b.", 130) + "com",
	} {
		if registrableEmail(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRegisterRefusesAMalformedAddressWhenAsked(t *testing.T) {
	register := func(check bool, email, password string) (*MemoryUserStore, error) {
		cfg := testConfig(testSecret)
		cfg.CheckEmailOnRegister = check
		users := NewMemoryUserStore()
		svc, err := NewService(cfg, users, NewMemorySessionStore())
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = svc.Register(context.Background(), RegisterInput{Email: email, Password: password, TenantID: "t1"})
		return users, err
	}
	// Before the password, and before anything is stored.
	users, err := register(true, "mario@gmail", "xy")
	if !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("register = %v, want ErrInvalidEmail", err)
	}
	if got := HTTPErrorFor(err); got != HTTPErrInvalidEmail || got.Status != 400 || got.Code != CodeInvalidInput {
		t.Errorf("envelope = %+v", got)
	}
	if _, err := users.GetUserByEmail(context.Background(), "mario@gmail", "t1"); err == nil {
		t.Error("the refused address has an account")
	}
	if _, err := register(true, "", "password1"); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("empty address = %v, want ErrInvalidInput as before", err)
	}
	if _, err := register(true, "  Mario@Example.com ", "password1"); err != nil {
		t.Errorf("an address to normalise = %v, want accepted", err)
	}
	// Off, the default, nothing changes.
	if _, err := register(DefaultConfig(testSecret).CheckEmailOnRegister, "mario@gmail", "password1"); err != nil {
		t.Errorf("with the option off = %v, want accepted as before", err)
	}
}
