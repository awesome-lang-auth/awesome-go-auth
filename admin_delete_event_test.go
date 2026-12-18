package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// AdminOptions.DeleteUserEmitsEvent: DELETE <admin>/api/users/:id publishes
// the identity.user.deleted that DELETE <prefix>/account publishes, through the
// same bus and so the same outgoing-webhook path, in the same payload.

type deleteEventFixture struct {
	auth  *Auth
	users *MemoryUserStore

	mu         sync.Mutex
	events     []Event
	deliveries []WebhookAttempt
	delivered  chan struct{}
}

func newDeleteEventFixture(t *testing.T) *deleteEventFixture {
	t.Helper()
	f := &deleteEventFixture{users: NewMemoryUserStore(), delivered: make(chan struct{}, 8)}
	bus := NewEventBus()
	bus.Subscribe(EventBusWildcard, func(ev Event) {
		f.mu.Lock()
		f.events = append(f.events, ev)
		f.mu.Unlock()
	})
	hooks := NewMemoryWebhookStore()
	if _, err := hooks.AddWebhook(context.Background(), WebhookConfig{
		URL: "https://hooks.invalid/auth-events", Events: []string{EventUserDeleted}, Secret: "whsec-test",
	}); err != nil {
		t.Fatalf("add webhook: %v", err)
	}
	emitter := &WebhookEmitter{Store: hooks, Sender: &WebhookSender{Deliverer: WebhookDelivererFunc(
		func(_ context.Context, attempt WebhookAttempt) error {
			f.mu.Lock()
			f.deliveries = append(f.deliveries, attempt)
			f.mu.Unlock()
			f.delivered <- struct{}{}
			return nil
		})}}
	emitter.Subscribe(bus)

	cfg := DefaultConfig(testSecret)
	cfg.Events = bus
	a, err := NewWithConfig(cfg, WithUserStore(f.users), WithSessionStore(NewMemorySessionStore()))
	if err != nil {
		t.Fatalf("new auth: %v", err)
	}
	f.auth = a
	return f
}

func (f *deleteEventFixture) user(t *testing.T, id, email string) User {
	t.Helper()
	u, err := f.users.CreateUser(context.Background(), User{ID: id, Email: email})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func (f *deleteEventFixture) adminDelete(t *testing.T, id string, emit bool) int {
	t.Helper()
	cfg := DefaultHTTPConfig()
	cfg.Admin = AdminOptions{Enabled: true, AccessPolicy: AdminOpen(), DeleteUserEmitsEvent: emit}
	req := httptest.NewRequest(http.MethodDelete, cfg.AdminPath()+"/api/users/"+id, nil)
	rec := httptest.NewRecorder()
	f.auth.AdminHandler(cfg).ServeHTTP(rec, req)
	return rec.Code
}

func (f *deleteEventFixture) deletedEvents() []Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Event
	for _, ev := range f.events {
		if ev.Name == EventUserDeleted {
			out = append(out, ev)
		}
	}
	return out
}

func (f *deleteEventFixture) waitDeliveries(t *testing.T, n int) []WebhookAttempt {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-f.delivered:
		case <-time.After(5 * time.Second):
			t.Fatalf("waited for %d webhook deliveries, got %d", n, i)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]WebhookAttempt(nil), f.deliveries...)
}

func TestAdminDeleteUserEmitsTheAccountDeletionEventWhenAsked(t *testing.T) {
	f := newDeleteEventFixture(t)
	self := f.user(t, "usr_self", "self@example.invalid")
	byAdmin := f.user(t, "usr_admin_deleted", "admin-deleted@example.invalid")

	// DELETE <prefix>/account, the route the event belongs to.
	if err := f.auth.DeleteAccount(context.Background(), DeleteAccountInput{UserID: self.ID}); err != nil {
		t.Fatalf("delete account: %v", err)
	}
	// DELETE <admin>/api/users/:id with the option.
	if got := f.adminDelete(t, byAdmin.ID, true); got != http.StatusOK {
		t.Fatalf("admin DELETE = %d, want 200", got)
	}

	events := f.deletedEvents()
	if len(events) != 2 {
		t.Fatalf("identity.user.deleted published %d times, want once per route", len(events))
	}
	own, admin := events[0], events[1]
	if own.UserID != self.ID || admin.UserID != byAdmin.ID {
		t.Fatalf("user ids = %q, %q; want %q, %q", own.UserID, admin.UserID, self.ID, byAdmin.ID)
	}
	if admin.TenantID != own.TenantID || admin.SessionID != own.SessionID || admin.Data != nil || own.Data != nil {
		t.Fatalf("payloads differ: account %+v, admin %+v", own, admin)
	}

	// The same webhook path: one delivery each, same envelope bar the user id
	// and the instant.
	attempts := f.waitDeliveries(t, 2)
	bodies := map[string]map[string]any{}
	for _, a := range attempts {
		if a.Event != EventUserDeleted {
			t.Fatalf("delivered %q, want %q", a.Event, EventUserDeleted)
		}
		var body map[string]any
		if err := json.Unmarshal(a.Body, &body); err != nil {
			t.Fatalf("webhook body: %v", err)
		}
		meta, _ := body["metadata"].(map[string]any)
		id, _ := meta["userId"].(string)
		delete(meta, "userId")
		delete(body, "timestamp")
		bodies[id] = body
	}
	ownBody, adminBody := bodies[self.ID], bodies[byAdmin.ID]
	if ownBody == nil || adminBody == nil {
		t.Fatalf("deliveries %v do not name both users", bodies)
	}
	ownJSON, _ := json.Marshal(ownBody)
	adminJSON, _ := json.Marshal(adminBody)
	if string(ownJSON) != string(adminJSON) {
		t.Fatalf("webhook bodies differ:\n account %s\n admin   %s", ownJSON, adminJSON)
	}
	if adminBody["version"] != OutgoingWebhookVersion {
		t.Fatalf("version = %v, want %q", adminBody["version"], OutgoingWebhookVersion)
	}
}

func TestAdminDeleteUserPublishesNothingByDefault(t *testing.T) {
	f := newDeleteEventFixture(t)
	u := f.user(t, "usr_quiet", "quiet@example.invalid")
	if got := f.adminDelete(t, u.ID, false); got != http.StatusOK {
		t.Fatalf("admin DELETE = %d, want 200", got)
	}
	if events := f.deletedEvents(); len(events) != 0 {
		t.Fatalf("published %+v without the option, want nothing (the reference's route)", events)
	}
}

func TestAdminDeleteUserThatFailsPublishesNothing(t *testing.T) {
	f := newDeleteEventFixture(t)
	if got := f.adminDelete(t, "usr_missing", true); got != http.StatusInternalServerError {
		t.Fatalf("admin DELETE of a missing user = %d, want the store's 500", got)
	}
	if events := f.deletedEvents(); len(events) != 0 {
		t.Fatalf("published %+v for a delete that failed", events)
	}
}
