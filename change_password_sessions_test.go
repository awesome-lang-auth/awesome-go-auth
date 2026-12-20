package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Tests for Config.RevokeOtherSessionsOnPasswordChange: off, a change leaves
// the account's sessions alive, as the reference's does; on, it ends every one
// but the session it was asked from.

func endOthersOnChange(c *Config) { c.RevokeOtherSessionsOnPasswordChange = true }

func (f *revokedEventsFixture) change(user User, keep string) error {
	return f.svc.ChangePassword(context.Background(), ChangePasswordInput{
		UserID: user.ID, TenantID: user.TenantID, CurrentPassword: "password1", NewPassword: "newpassword1", SessionID: keep,
	})
}

func (f *revokedEventsFixture) refreshErr(tokens AuthTokens) error {
	_, err := f.svc.Refresh(context.Background(), tokens.RefreshToken)
	return err
}

func TestChangePasswordLeavesSessionsAliveByDefault(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	user, mine := registerUser(t, f.svc, "default@example.com", "t1")
	other := login(t, f.svc, "default@example.com", "password1")
	if err := f.change(user, sessionIDOf(t, mine.AccessToken)); err != nil {
		t.Fatalf("change: %v", err)
	}
	if err := f.refreshErr(other); err != nil {
		t.Errorf("the other session = %v, want alive with the option off", err)
	}
	if got := f.named(EventSessionRevoked); len(got) != 0 {
		t.Errorf("raised %+v", got)
	}
}

func TestChangePasswordEndsTheOtherSessions(t *testing.T) {
	for name, store := range map[string]SessionStore{
		"listing": NewMemorySessionStore(),
		"bulk":    &othersRevokingSessions{MemorySessionStore: NewMemorySessionStore()},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRevokedEventsFixture(t, store, endOthersOnChange)
			user, mine := registerUser(t, f.svc, "change@example.com", "t1")
			other := login(t, f.svc, "change@example.com", "password1")
			_, stranger := registerUser(t, f.svc, "stranger@example.com", "t1")

			if err := f.change(user, sessionIDOf(t, mine.AccessToken)); err != nil {
				t.Fatalf("change: %v", err)
			}
			if err := f.refreshErr(other); !errors.Is(err, ErrSessionRevoked) {
				t.Errorf("the other session = %v, want ErrSessionRevoked", err)
			}
			if err := f.refreshErr(mine); err != nil {
				t.Errorf("the session that asked = %v, want alive", err)
			}
			if err := f.refreshErr(stranger); err != nil {
				t.Errorf("another account's session = %v, want alive", err)
			}
			f.onlyRevoked(t, user.ID, SessionRevokedByPasswordChange, sessionIDOf(t, other.AccessToken))
			if got := f.named(EventUserPasswordChanged); len(got) != 1 {
				t.Errorf("identity.user.password.changed raised %d times, want once as before", len(got))
			}
			if bulk, ok := store.(*othersRevokingSessions); ok && bulk.calls != 1 {
				t.Errorf("RevokeOtherSessionsForUser called %d times, want 1", bulk.calls)
			}
		})
	}
}

func TestChangePasswordKeepsNoSessionItCannotName(t *testing.T) {
	f := newRevokedEventsFixture(t, nil, endOthersOnChange)
	user, mine := registerUser(t, f.svc, "nameless@example.com", "t1")
	if err := f.change(user, ""); err != nil {
		t.Fatalf("change: %v", err)
	}
	if err := f.refreshErr(mine); !errors.Is(err, ErrSessionRevoked) {
		t.Errorf("session = %v, want ErrSessionRevoked", err)
	}
}

func TestARefusedChangeEndsNothing(t *testing.T) {
	f := newRevokedEventsFixture(t, nil, endOthersOnChange)
	user, mine := registerUser(t, f.svc, "refused@example.com", "t1")
	other := login(t, f.svc, "refused@example.com", "password1")
	err := f.svc.ChangePassword(context.Background(), ChangePasswordInput{
		UserID: user.ID, TenantID: user.TenantID, CurrentPassword: "wrong", NewPassword: "newpassword1", SessionID: sessionIDOf(t, mine.AccessToken),
	})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("change = %v", err)
	}
	if err := f.refreshErr(other); err != nil {
		t.Errorf("the other session = %v, want alive", err)
	}
}

// A store that fails leaves the password changed and says so: an error the
// route answers as the generic 500, and a line for the operator.
func TestChangePasswordFailsWhenTheOthersCannotBeEnded(t *testing.T) {
	store := &recordingSessionStore{MemorySessionStore: NewMemorySessionStore(), refuse: map[string]error{}}
	f := newRevokedEventsFixture(t, store, endOthersOnChange)
	user, mine := registerUser(t, f.svc, "stuck@example.com", "t1")
	other := login(t, f.svc, "stuck@example.com", "password1")
	store.refuse[sessionIDOf(t, other.AccessToken)] = ErrInvalidToken
	err := f.change(user, sessionIDOf(t, mine.AccessToken))
	if err == nil || ChangePasswordHTTPError(err).Status != 500 {
		t.Fatalf("change = %v, want the generic 500", err)
	}
	login(t, f.svc, "stuck@example.com", "newpassword1")
	if !strings.Contains(strings.Join(f.logged, "\n"), "password change for user") {
		t.Errorf("not logged: %q", f.logged)
	}
}

func TestRevokeOtherSessionsNeedsAStoreThatCan(t *testing.T) {
	if _, err := New(WithSessionStore(bareSessionStore{}), WithRevokeOtherSessionsOnPasswordChange(true)); err == nil {
		t.Error("New accepted a store that can end no session of an account")
	}
	a, err := New(WithRevokeOtherSessionsOnPasswordChange(true))
	if err != nil || !a.Service().cfg.RevokeOtherSessionsOnPasswordChange {
		t.Errorf("New = %v, field not set", err)
	}
	if DefaultConfig(testSecret).RevokeOtherSessionsOnPasswordChange {
		t.Error("DefaultConfig turns the option on")
	}
}

func TestSessionIDOfAccessToken(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	_, tokens := registerUser(t, f.svc, "sid@example.com", "t1")
	if got := f.auth.SessionIDOfAccessToken(tokens.AccessToken); got == "" || got != sessionIDOf(t, tokens.AccessToken) {
		t.Errorf("sid = %q", got)
	}
	for _, bad := range []string{"", "x.y.z", tokens.RefreshToken, tokens.AccessToken + "x"} {
		if got := f.auth.SessionIDOfAccessToken(bad); got != "" {
			t.Errorf("SessionIDOfAccessToken(%.10q) = %q, want none", bad, got)
		}
	}
}

type othersRevokingSessions struct {
	*MemorySessionStore
	calls int
}

func (s *othersRevokingSessions) RevokeOtherSessionsForUser(ctx context.Context, userID, tenantID, keep string) error {
	s.calls++
	sessions, err := s.ListSessionsForUser(ctx, userID, tenantID)
	for _, session := range sessions {
		if session.ID != keep {
			err = errors.Join(err, s.RevokeSessionByID(ctx, session.ID))
		}
	}
	return err
}
