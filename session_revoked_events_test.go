package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests for Config.SessionRevokedEvents: off, the acts that end a session say
// nothing, as in the reference; on, each raises one identity.session.revoked
// that names what it ended.

type revokedEventsFixture struct {
	svc   *Service
	auth  *Auth
	users *MemoryUserStore
	clock time.Time

	mu     sync.Mutex
	events []Event
	logged []string
}

func newRevokedEventsFixture(t *testing.T, sessions SessionStore, opts ...func(*Config)) *revokedEventsFixture {
	t.Helper()
	f := &revokedEventsFixture{users: NewMemoryUserStore(), clock: time.Now().Truncate(time.Second)}
	if sessions == nil {
		sessions = NewMemorySessionStore()
	}
	cfg := testConfig(testSecret)
	cfg.SessionRevokedEvents = true
	cfg.RevokeSessionsOnPasswordReset = true
	cfg.Events = NewEventBus()
	cfg.Logger = func(format string, args ...any) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.logged = append(f.logged, fmt.Sprintf(format, args...))
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.Events != nil {
		cfg.Events.Subscribe(EventBusWildcard, func(ev Event) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, ev)
		})
	}
	a, err := NewWithConfig(cfg, WithUserStore(f.users), WithSessionStore(sessions))
	if err != nil {
		t.Fatalf("new auth: %v", err)
	}
	f.auth, f.svc = a, a.Service()
	f.svc.now = func() time.Time { return f.clock }
	return f
}

func (f *revokedEventsFixture) named(name string) []Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Event
	for _, ev := range f.events {
		if ev.Name == name {
			out = append(out, ev)
		}
	}
	return out
}

func (f *revokedEventsFixture) onlyRevoked(t *testing.T, userID, reason string, want ...string) Event {
	t.Helper()
	got := f.named(EventSessionRevoked)
	if len(got) != 1 {
		t.Fatalf("raised %d identity.session.revoked, want 1: %+v", len(got), got)
	}
	ev := got[0]
	ids, _ := ev.Data["sessionIds"].([]string)
	ids = slices.Sorted(slices.Values(ids))
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("sessionIds = %v, want %v", ids, want)
	}
	if ev.UserID != userID || ev.Data["reason"] != reason || len(ev.Data) != 2 {
		t.Errorf("event = %+v, want user %s and reason %s and nothing else", ev, userID, reason)
	}
	if wantSID := ""; len(want) == 1 {
		wantSID = want[0]
		if ev.SessionID != wantSID {
			t.Errorf("SessionID = %q, want %q", ev.SessionID, wantSID)
		}
	} else if ev.SessionID != "" {
		t.Errorf("SessionID = %q with %d sessions, want none", ev.SessionID, len(want))
	}
	return ev
}

func (f *revokedEventsFixture) reset(t *testing.T, email string) error {
	t.Helper()
	return f.svc.ResetPassword(context.Background(), ResetPasswordInput{Token: mintResetToken(t, f.svc, email), NewPassword: "newpassword1"})
}

func TestPasswordResetAnnouncesTheSessionsItEnds(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	user, first := registerUser(t, f.svc, "reset@example.com", "t1")
	other, _ := registerUser(t, f.svc, "other@example.com", "t1")
	second := login(t, f.svc, "reset@example.com", "password1")

	if err := f.reset(t, "reset@example.com"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	f.onlyRevoked(t, user.ID, SessionRevokedByPasswordReset, sessionIDOf(t, first.AccessToken), sessionIDOf(t, second.AccessToken))
	if user.ID == other.ID {
		t.Fatal("precondition: two accounts")
	}

	// The session opened with the new password is alive, and a second reset
	// names it among the ones that may still hold an accepted token.
	third := login(t, f.svc, "reset@example.com", "newpassword1")
	for _, ev := range f.named(EventSessionRevoked) {
		if slices.Contains(ev.Data["sessionIds"].([]string), sessionIDOf(t, third.AccessToken)) {
			t.Error("the session opened after the reset was announced as ended")
		}
	}
}

// A bulk revoker says nothing about which sessions it ended: the ids still
// reach the event.
func TestPasswordResetAnnouncesWithABulkRevoker(t *testing.T) {
	store := &bulkRevokingSessions{MemorySessionStore: NewMemorySessionStore()}
	f := newRevokedEventsFixture(t, store)
	user, tokens := registerUser(t, f.svc, "bulk@example.com", "t1")
	if err := f.reset(t, "bulk@example.com"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if store.calls != 1 {
		t.Fatalf("RevokeSessionsForUser called %d times, want 1", store.calls)
	}
	f.onlyRevoked(t, user.ID, SessionRevokedByPasswordReset, sessionIDOf(t, tokens.AccessToken))
}

type bulkRevokingSessions struct {
	*MemorySessionStore
	calls int
}

func (s *bulkRevokingSessions) RevokeSessionsForUser(ctx context.Context, userID, tenantID string) error {
	s.calls++
	sessions, err := s.ListSessionsForUser(ctx, userID, tenantID)
	for _, session := range sessions {
		err = errors.Join(err, s.RevokeSessionByID(ctx, session.ID))
	}
	return err
}

// Only the sessions whose access token may still be accepted are named.
func TestPasswordResetLeavesOutSessionsWithNoLiveAccessToken(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	user, idle := registerUser(t, f.svc, "idle@example.com", "t1")
	refreshed := login(t, f.svc, "idle@example.com", "password1")
	f.clock = f.clock.Add(f.svc.cfg.AccessTokenTTL + f.svc.cfg.ClockSkew + accessTokenAcceptanceMargin + time.Second)
	if _, err := f.svc.Refresh(context.Background(), refreshed.RefreshToken); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := f.reset(t, "idle@example.com"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	f.onlyRevoked(t, user.ID, SessionRevokedByPasswordReset, sessionIDOf(t, refreshed.AccessToken))
	if _, err := f.svc.Refresh(context.Background(), idle.RefreshToken); !errors.Is(err, ErrSessionRevoked) {
		t.Errorf("the idle session refreshed: %v; it is ended even when it is not announced", err)
	}
}

func TestMayHoldAcceptedAccessToken(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	now := f.clock
	window := f.svc.cfg.AccessTokenTTL + f.svc.cfg.ClockSkew + accessTokenAcceptanceMargin
	old := now.Add(-48 * time.Hour)
	expiring := func(mint time.Time) time.Time { return mint.Add(f.svc.cfg.RefreshTokenTTL) }
	recent := now.Add(-window + time.Second)
	for name, tc := range map[string]struct {
		session Session
		want    bool
	}{
		"opened inside the window":    {Session{CreatedAt: recent, ExpiresAt: expiring(recent)}, true},
		"opened outside it":           {Session{CreatedAt: now.Add(-window), ExpiresAt: expiring(now.Add(-window))}, false},
		"refreshed inside the window": {Session{CreatedAt: old, ExpiresAt: expiring(recent)}, true},
		"stepped up inside it":        {Session{CreatedAt: old, ExpiresAt: expiring(old), MFAAt: &recent}, true},
		"no expiry recorded":          {Session{CreatedAt: old}, true},
	} {
		if got := f.svc.mayHoldAcceptedAccessToken(tc.session, now); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// A long list is cut in several events, and nothing is lost.
func TestRevokedSessionsAreAnnouncedInBoundedEvents(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	var ids []string
	for i := range maxSessionIDsPerEvent + 1 {
		ids = append(ids, fmt.Sprintf("s%03d", i))
	}
	f.svc.publishSessionsRevoked(context.Background(), "u1", SessionRevokedByPasswordReset, ids...)
	var got []string
	evs := f.named(EventSessionRevoked)
	for _, ev := range evs {
		part := ev.Data["sessionIds"].([]string)
		if len(part) > maxSessionIDsPerEvent {
			t.Errorf("an event names %d sessions", len(part))
		}
		got = append(got, part...)
	}
	if len(evs) != 2 || !slices.Equal(got, ids) {
		t.Errorf("%d events naming %d sessions, want 2 naming %d", len(evs), len(got), len(ids))
	}
}

// listRefusingSessions revokes in bulk and cannot list afterwards.
type listRefusingSessions struct{ *MemorySessionStore }

func (listRefusingSessions) RevokeSessionsForUser(context.Context, string, string) error { return nil }
func (listRefusingSessions) ListSessionsForUser(context.Context, string, string) ([]Session, error) {
	return nil, errors.New("index throttled")
}

func TestPasswordResetSucceedsWhenTheAnnouncementCannot(t *testing.T) {
	f := newRevokedEventsFixture(t, listRefusingSessions{NewMemorySessionStore()})
	registerUser(t, f.svc, "quiet@example.com", "t1")
	if err := f.reset(t, "quiet@example.com"); err != nil {
		t.Fatalf("a listing that fails failed the reset: %v", err)
	}
	if got := f.named(EventSessionRevoked); len(got) != 0 {
		t.Errorf("announced %+v without a listing", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(strings.Join(f.logged, "\n"), "index throttled") {
		t.Errorf("the missing announcement was not logged: %q", f.logged)
	}
}

func TestClosingASessionAnnouncesIt(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	user, tokens := registerUser(t, f.svc, "close@example.com", "t1")
	sid := sessionIDOf(t, tokens.AccessToken)

	if err := f.svc.RevokeUserSession(context.Background(), "usr_other", "t1", sid); err == nil {
		t.Fatal("another account closed the session")
	}
	if got := f.named(EventSessionRevoked); len(got) != 0 {
		t.Fatalf("a refused closing raised %+v", got)
	}
	if err := f.svc.RevokeUserSession(context.Background(), user.ID, user.TenantID, sid); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	f.onlyRevoked(t, user.ID, SessionRevokedByUser, sid)
}

func TestAdminSessionRevocationAnnouncesIt(t *testing.T) {
	f := newRevokedEventsFixture(t, nil)
	user, tokens := registerUser(t, f.svc, "byadmin@example.com", "t1")
	sid := sessionIDOf(t, tokens.AccessToken)
	cfg := DefaultHTTPConfig()
	cfg.Admin = AdminOptions{Enabled: true, AccessPolicy: AdminOpen()}
	rec := httptest.NewRecorder()
	f.auth.AdminHandler(cfg).ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, cfg.AdminPath()+"/api/sessions/"+sid, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE session = %d %s", rec.Code, rec.Body)
	}
	f.onlyRevoked(t, user.ID, SessionRevokedByID, sid)
}

func TestSpentStepUpBudgetAnnouncesTheSession(t *testing.T) {
	f := newStepUpFixture(t, false)
	bus := NewEventBus()
	var got []Event
	bus.Subscribe(EventSessionRevoked, func(ev Event) { got = append(got, ev) })
	f.svc.cfg.Events, f.svc.cfg.SessionRevokedEvents = bus, true
	user := f.register(t, "budget@example.com")
	secret := f.enrolTOTP(t, user)
	tokens := f.totpSession(t, user, secret)
	sid := sessionIDOf(t, tokens.AccessToken)
	for range StepUpFailureLimit {
		if len(got) != 0 {
			t.Fatalf("announced before the last try: %+v", got)
		}
		_, _ = f.svc.StepUp(context.Background(), tokens.AccessToken, "totp", f.wrongTOTP(t, secret))
	}
	if len(got) != 1 || got[0].SessionID != sid || got[0].UserID != user.ID || got[0].Data["reason"] != SessionRevokedByStepUpBudget {
		t.Fatalf("events = %+v, want session %s announced once", got, sid)
	}
}

func TestReplayedCodeAnnouncesTheSession(t *testing.T) {
	f := newIDPFixture(t)
	bus := NewEventBus()
	var got []Event
	bus.Subscribe(EventSessionRevoked, func(ev Event) { got = append(got, ev) })
	f.idp.authSvc.cfg.Events, f.idp.authSvc.cfg.SessionRevokedEvents = bus, true
	code := f.authorize(t, idpTestClient, url.Values{"scope": {"openid offline_access"}})
	_, body := f.token(t, code, idpTestClient)
	sid, _ := decodeJWTPayload(t, body["access_token"].(string))["sid"].(string)
	if len(got) != 0 {
		t.Fatalf("the exchange raised %+v", got)
	}
	f.token(t, code, idpTestClient)
	if len(got) != 1 || got[0].SessionID != sid || got[0].UserID != f.user.ID || got[0].Data["reason"] != SessionRevokedByCodeReplay {
		t.Fatalf("events = %+v, want session %s announced once", got, sid)
	}
}

func TestAccountClaimAnnouncesTheSessionsItEnds(t *testing.T) {
	f := newLinkClaimFixture(t, nil, nil)
	bus := NewEventBus()
	var got []Event
	bus.Subscribe(EventSessionRevoked, func(ev Event) { got = append(got, ev) })
	f.auth.service.cfg.Events, f.auth.service.cfg.SessionRevokedEvents = bus, true
	user, tokens := f.preRegister(t, "victim@example.com")
	if _, err := f.auth.service.claimUnverifiedAccount(context.Background(), user); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(got) != 1 || got[0].SessionID != sessionIDOf(t, tokens.AccessToken) || got[0].Data["reason"] != SessionRevokedByAccountClaim {
		t.Fatalf("events = %+v, want the pre-registrant's session", got)
	}
}

// replayKillingSessions ends a session whose rotated-out token comes back and
// reports it as a token it does not know, as a store that detects the replay on
// its own does.
type replayKillingSessions struct {
	*MemorySessionStore
	rotated map[string]string
}

func (s *replayKillingSessions) UpdateSession(ctx context.Context, session Session) error {
	if old, err := s.GetSessionByID(ctx, session.ID); err == nil {
		s.rotated[old.RefreshTokenHash] = session.ID
	}
	return s.MemorySessionStore.UpdateSession(ctx, session)
}

func (s *replayKillingSessions) GetSessionByRefreshTokenHash(ctx context.Context, hash string) (Session, error) {
	if id, ok := s.rotated[hash]; ok {
		_ = s.RevokeSessionByID(ctx, id)
		return Session{}, ErrSessionNotFound
	}
	return s.MemorySessionStore.GetSessionByRefreshTokenHash(ctx, hash)
}

func TestReplayedRefreshTokenAnnouncesTheSession(t *testing.T) {
	store := &replayKillingSessions{NewMemorySessionStore(), map[string]string{}}
	f := newRevokedEventsFixture(t, store)
	user, tokens := registerUser(t, f.svc, "stolen@example.com", "t1")
	f.clock = f.clock.Add(time.Minute)
	if _, err := f.svc.Refresh(context.Background(), tokens.RefreshToken); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if got := f.named(EventSessionRevoked); len(got) != 0 {
		t.Fatalf("a good refresh raised %+v", got)
	}
	if _, err := f.svc.Refresh(context.Background(), tokens.RefreshToken); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("replay = %v, want ErrSessionNotFound", err)
	}
	f.onlyRevoked(t, user.ID, SessionRevokedByRefreshReplay, sessionIDOf(t, tokens.AccessToken))
}

// The sign-out raises the logout whichever token it is made with, and only it.
func TestLogoutRaisesOneEventWithEitherToken(t *testing.T) {
	for name, logout := range map[string]func(*revokedEventsFixture, AuthTokens) error{
		"refresh token": func(f *revokedEventsFixture, tokens AuthTokens) error {
			return f.svc.Logout(context.Background(), tokens.RefreshToken)
		},
		"access token": func(f *revokedEventsFixture, tokens AuthTokens) error {
			return f.svc.LogoutAccessToken(context.Background(), tokens.AccessToken)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRevokedEventsFixture(t, nil)
			user, tokens := registerUser(t, f.svc, "bye@example.com", "t1")
			if err := logout(f, tokens); err != nil {
				t.Fatalf("logout: %v", err)
			}
			got := f.named(EventAuthLogout)
			if len(got) != 1 || got[0].UserID != user.ID || got[0].SessionID != sessionIDOf(t, tokens.AccessToken) {
				t.Errorf("logout events = %+v, want one with the user and the session", got)
			}
			if extra := f.named(EventSessionRevoked); len(extra) != 0 {
				t.Errorf("the logout also raised %+v", extra)
			}
		})
	}
}

// Off, which is the default, and with no bus, everything is as it was.
func TestSessionRevokedEventsAreOffByDefault(t *testing.T) {
	if DefaultConfig(testSecret).SessionRevokedEvents {
		t.Fatal("DefaultConfig turns the events on")
	}
	for name, opt := range map[string]func(*Config){
		"off":    func(c *Config) { c.SessionRevokedEvents = false },
		"no bus": func(c *Config) { c.Events = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRevokedEventsFixture(t, nil, opt)
			user, tokens := registerUser(t, f.svc, "off@example.com", "t1")
			if err := f.svc.RevokeUserSession(context.Background(), user.ID, user.TenantID, sessionIDOf(t, tokens.AccessToken)); err != nil {
				t.Fatal(err)
			}
			if err := f.reset(t, "off@example.com"); err != nil {
				t.Fatal(err)
			}
			if got := f.named(EventSessionRevoked); len(got) != 0 {
				t.Errorf("raised %+v", got)
			}
		})
	}
	a, err := New(WithSessionRevokedEvents(true))
	if err != nil || !a.Service().cfg.SessionRevokedEvents {
		t.Errorf("WithSessionRevokedEvents(true) = %v, field not set", err)
	}
}
