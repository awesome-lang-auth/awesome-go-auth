package auth

import (
	"context"
	"errors"
	"strings"
	"time"
)

// identity.session.revoked, raised for the sessions this service ends
// (Config.SessionRevokedEvents).
//
// Ending a session ends its refresh token at once and says nothing to whoever
// verifies access tokens on its own: a resource server, an API gateway's
// authorizer. Under SessionCheckOn "refresh" the access tokens of an ended
// session go on being accepted there until they expire. The logout has always
// been announced (identity.auth.logout, with the session on it); every other
// way a session ends was silent, in this port as in the reference, which
// declares identity.session.revoked and raises it nowhere. With the option on,
// each of them raises it, so that a verifier that keeps a list of ended
// sessions can refuse their tokens in seconds.
//
// The shape is one event per act, not one per session: a reset of an account
// with forty sessions is one publication, one telemetry row and one webhook
// delivery. Data carries "reason", one of the SessionRevokedBy values, and
// "sessionIds", the sessions the act ended; Event.SessionID repeats the id when
// there is exactly one. An act that ends more than maxSessionIDsPerEvent
// sessions is announced in several events, none with a longer list.

// The values of data.reason on identity.session.revoked.
const (
	// SessionRevokedByPasswordReset is POST <prefix>/reset-password under
	// Config.RevokeSessionsOnPasswordReset.
	SessionRevokedByPasswordReset = "password-reset"
	// SessionRevokedByPasswordChange is POST <prefix>/change-password under
	// Config.RevokeOtherSessionsOnPasswordChange.
	SessionRevokedByPasswordChange = "password-change"
	// SessionRevokedByUser is DELETE <prefix>/sessions/:handle: the account
	// closed one of its own sessions.
	SessionRevokedByUser = "session-deleted"
	// SessionRevokedByID is Service.RevokeSessionByID, which DELETE
	// <admin>/api/sessions/:handle calls.
	SessionRevokedByID = "admin"
	// SessionRevokedByStepUpBudget is a session that spent its step-up tries
	// (StepUpFailureLimit).
	SessionRevokedByStepUpBudget = "step-up-budget"
	// SessionRevokedByAccountClaim is an unverified account claimed through a
	// provider link, which ends the sessions opened before the claim.
	SessionRevokedByAccountClaim = "account-claimed"
	// SessionRevokedByCodeReplay is the session of an OIDC authorization code
	// that was presented twice.
	SessionRevokedByCodeReplay = "code-replay"
	// SessionRevokedByRefreshReplay is a session whose store ended it because
	// a refresh token already rotated out was presented again.
	SessionRevokedByRefreshReplay = "refresh-replay"
)

const (
	// maxSessionIDsPerEvent bounds data.sessionIds.
	maxSessionIDsPerEvent = 100
	// accessTokenAcceptanceMargin is added to the access token's lifetime when
	// deciding whether a session may still hold an accepted one: the verifiers
	// the event is for run on other clocks, with a tolerance of their own.
	accessTokenAcceptanceMargin = 5 * time.Minute
)

// announcesRevokedSessions reports whether identity.session.revoked is raised
// at all. The sites test it before reading anything, so that an instance with
// the option off, or with no bus, pays nothing.
func (s *Service) announcesRevokedSessions() bool {
	return s.cfg.SessionRevokedEvents && s.cfg.Events != nil
}

// publishSessionsRevoked raises identity.session.revoked for sessionIDs of
// userID. It does nothing with the option off or no session to name.
func (s *Service) publishSessionsRevoked(ctx context.Context, userID, reason string, sessionIDs ...string) {
	if !s.announcesRevokedSessions() || userID == "" {
		return
	}
	for len(sessionIDs) > 0 {
		n := min(len(sessionIDs), maxSessionIDsPerEvent)
		ids := append([]string(nil), sessionIDs[:n]...)
		sessionIDs = sessionIDs[n:]
		s.publish(ctx, func() Event {
			ev := Event{
				Name:   EventSessionRevoked,
				UserID: userID,
				Data:   map[string]any{"reason": reason, "sessionIds": ids},
			}
			if len(ids) == 1 {
				ev.SessionID = ids[0]
			}
			return ev
		})
	}
}

// announceRevokedSessionsOf raises identity.session.revoked for the sessions of
// user that are revoked and may still hold an accepted access token. The acts
// that end an account's sessions all at once call it after the revocation,
// because a UserSessionRevoker does not say which sessions it ended.
//
// It names what the listing (SessionAdminStore.ListSessionsForUser) reports
// revoked, whichever act revoked it: naming a session again is harmless to a
// list of ended sessions, and repairs an announcement that was lost. A session
// opened since with the new password is not revoked and is not named.
// Sessions whose last access token has expired are left out, because there is
// nothing left to refuse: an account's event names the sessions used in the
// last minutes, not the ones of the last month.
//
// It is best effort and never fails its caller, whose revocation has been done
// by then: a store that cannot list, or a listing that fails, is logged. The
// announcement is as complete as the listing — a store that lists from an
// eventually consistent index may leave out a session opened a moment before —
// while the revocation itself stays the store's contract. It runs without
// ctx's cancellation, as the revocations it follows do.
func (s *Service) announceRevokedSessionsOf(ctx context.Context, user User, reason string) {
	if !s.announcesRevokedSessions() {
		return
	}
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	store, ok := s.sessions.(SessionAdminStore)
	if !ok {
		s.logf("auth: %s for user %q: the session store cannot list sessions, so the ended ones were not announced; their access tokens are accepted elsewhere until they expire", reason, user.ID)
		return
	}
	sessions, err := store.ListSessionsForUser(ctx, user.ID, user.TenantID)
	if err != nil {
		s.logf("auth: %s for user %q: the ended sessions could not be listed and were not announced; their access tokens are accepted elsewhere until they expire: %v", reason, user.ID, err)
		return
	}
	now := s.now()
	var ids []string
	for _, session := range sessions {
		if session.RevokedAt != nil && s.mayHoldAcceptedAccessToken(session, now) {
			ids = append(ids, session.ID)
		}
	}
	s.publishSessionsRevoked(ctx, user.ID, reason, ids...)
}

// mayHoldAcceptedAccessToken reports whether the last access token minted for
// session can still be accepted by a verifier at now.
//
// A session does not record when it last minted one, but each of the three
// ways to mint leaves a trace: the opening is CreatedAt, a refresh moves
// ExpiresAt to its own time plus RefreshTokenTTL, and a step-up writes MFAAt.
// The latest of them is the last mint. A session with no ExpiresAt says
// nothing about its refreshes, so it counts as holding one. The reading of
// ExpiresAt assumes the RefreshTokenTTL of now: in the minutes after a
// deployment that raises it, a session refreshed before it looks older than it
// is.
func (s *Service) mayHoldAcceptedAccessToken(session Session, now time.Time) bool {
	if session.ExpiresAt.IsZero() {
		return true
	}
	last := session.CreatedAt
	if refreshed := session.ExpiresAt.Add(-s.cfg.RefreshTokenTTL); refreshed.After(last) {
		last = refreshed
	}
	if session.MFAAt != nil && session.MFAAt.After(last) {
		last = *session.MFAAt
	}
	return now.Before(last.Add(s.cfg.AccessTokenTTL + s.cfg.ClockSkew + accessTokenAcceptanceMargin))
}

// announceReplayedRefresh raises identity.session.revoked when a refresh was
// refused because the store found a token already rotated out and ended its
// session. The store reports that as ErrSessionNotFound, the answer of a token
// it never knew, so the session the (verified) token names is read: revoked, it
// is announced; absent or alive, nothing is.
func (s *Service) announceReplayedRefresh(ctx context.Context, claims tokenClaims, refusal error) {
	if !s.announcesRevokedSessions() || !errors.Is(refusal, ErrSessionNotFound) || strings.TrimSpace(claims.Sid) == "" {
		return
	}
	session, supported, err := s.lookupSession(ctx, claims.Sid, claims.Sub, claims.Tid)
	if !supported || err != nil || session.RevokedAt == nil || session.UserID != claims.Sub {
		return
	}
	s.publishSessionsRevoked(ctx, session.UserID, SessionRevokedByRefreshReplay, session.ID)
}

// announceSessionRevokedByID raises identity.session.revoked for a session
// revoked by its id alone, once the store has said whose it is
// (SessionLookupStore). An event that names no user is of no use to a
// subscriber, so a store that cannot look a session up by its id leaves the
// revocation unannounced, and logged.
func (s *Service) announceSessionRevokedByID(ctx context.Context, sessionID string) {
	if !s.announcesRevokedSessions() {
		return
	}
	lookup, ok := s.sessions.(SessionLookupStore)
	if !ok {
		s.logf("auth: session %s was revoked by its id but not announced: the session store cannot look a session up", sessionID)
		return
	}
	session, err := lookup.GetSessionByID(ctx, sessionID)
	if err != nil {
		s.logf("auth: session %s was revoked by its id but not announced: %v", sessionID, err)
		return
	}
	s.publishSessionsRevoked(ctx, session.UserID, SessionRevokedByID, session.ID)
}
