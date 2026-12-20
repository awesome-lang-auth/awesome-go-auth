package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// This file holds what linking a provider identity does to an account whose
// address was never verified: the claim.
//
// The shape it closes is pre-registration. Somebody registers the victim's
// address first, with a password of their own, before the victim ever signs
// up. Under EmailVerificationModeLazy that account signs in unverified, so its
// author can also hold a session, enrol an authenticator and start a change of
// address to a mailbox of their own. When the victim later signs in through a
// provider that vouches for the address, the account conflict sends them
// through /link-request, they prove the mailbox with the emailed token, and
// /link-verify binds their provider identity to the account. Until now that was
// all it did: the pre-registrant's password, sessions, authenticator and
// pending change of address went on working on an account that was now the
// victim's — and the change of address, confirmed from the pre-registrant's
// own mailbox, would take it back outright. The reference's link-verify
// (auth.router.ts:2344) and this port's had the same gap.
//
// So linking an account whose address was unverified, on a proof of that
// address, claims it for whoever gave the proof: everything an unproven holder
// could have set up is removed before the link is written, and the address is
// marked verified. Nothing is done to a verified account, whose holder proved
// the address before.
//
// Two paths carry that proof and run the claim: /link-verify on the conflict
// path (the stash names the provider identity and the address is the
// account's), and the callback under onEmailMatch: link when the provider
// positively asserted the address. The authenticated /link-request does not:
// the signed-in caller links an address to its own account, which proves the
// linked address and says nothing about the account's.
//
// What it cannot remove is a phone number: no store interface writes one.
// Under EmailVerificationModeNone a self-registered address counts as verified
// from the start, so the claim never runs there; a deployment that offers
// provider sign-in beside self-registration should verify addresses (strict).

// errClaimIncomplete is a claim that could not be made whole. It reaches the
// wire as the generic 500, and the route writes nothing: no link, no session,
// and the link token stays valid for a retry.
var errClaimIncomplete = errors.New("auth: the unverified account could not be secured before linking")

// claimUnverifiedAccount secures an unverified account for the holder of its
// address before a provider identity is linked to it, and returns the account
// as it now stands. A verified account is returned untouched.
//
// Order: the credentials first (password, reset token, authenticator, pending
// change of address), then the sessions, then the verified flag. A failure at
// any step stops the claim and the caller writes nothing, so the account is
// never marked verified — the one thing that would end a retry's claim — while
// something of the unproven holder's still works.
//
// It runs without ctx's cancellation, bounded by ctx's deadline: a client that
// goes away half-way must not leave a password cleared and the sessions alive.
func (s *Service) claimUnverifiedAccount(ctx context.Context, user User) (User, error) {
	if user.IsEmailVerified {
		return user, nil
	}
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	fail := func(step string, err error) (User, error) {
		s.logf("auth: linking unverified account %q: %s: %v; nothing was linked", user.ID, step, err)
		return User{}, fmt.Errorf("%w: %s", errClaimIncomplete, step)
	}

	passwords, hasPasswords := s.users.(UserPasswordStore)
	if user.PasswordHash != "" {
		if !hasPasswords {
			return fail("clear the password", errors.New("the user store cannot write a password"))
		}
		if err := passwords.UpdatePassword(ctx, user.ID, user.TenantID, ""); err != nil {
			return fail("clear the password", err)
		}
		user.PasswordHash = ""
	}
	if hasPasswords {
		// A reset link went to the address, so only its holder could use it;
		// it is cleared anyway, as every password change clears it.
		if err := passwords.ClearResetToken(ctx, user.ID, user.TenantID); err != nil {
			return fail("clear the reset token", err)
		}
	}
	if user.IsTOTPEnabled || strings.TrimSpace(user.TOTPSecret) != "" {
		totp, ok := s.users.(TOTPStore)
		if !ok {
			return fail("remove the authenticator", errors.New("the user store cannot write a TOTP secret"))
		}
		if err := totp.UpdateTOTPSecret(ctx, user.ID, user.TenantID, "", false); err != nil {
			return fail("remove the authenticator", err)
		}
		user.IsTOTPEnabled, user.TOTPSecret = false, ""
	}
	if user.PendingEmail != "" || user.EmailChangeTokenHash != "" {
		changes, ok := s.users.(EmailChangeStore)
		if !ok {
			return fail("cancel the pending change of address", errors.New("the user store cannot clear an email change"))
		}
		if err := changes.ClearEmailChangeToken(ctx, user.ID, user.TenantID); err != nil {
			return fail("cancel the pending change of address", err)
		}
		user.PendingEmail, user.EmailChangeTokenHash, user.EmailChangeTokenExpiry = "", "", nil
	}
	err := s.revokeEverySession(ctx, user)
	s.announceRevokedSessionsOf(ctx, user, SessionRevokedByAccountClaim)
	if err != nil {
		return fail("end the sessions", err)
	}
	if verification, ok := s.users.(EmailVerificationStore); ok {
		if err := verification.MarkEmailVerified(ctx, user.ID, user.TenantID, true); err != nil {
			return fail("mark the address verified", err)
		}
		user.IsEmailVerified = true
	}
	s.logf("auth: account %q was linked on a proof of its unverified address: its password, authenticator, pending change of address and sessions were removed", user.ID)
	return user, nil
}

// revokeEverySession ends every live session user holds, through
// UserSessionRevoker when the store has it and session by session through
// SessionAdminStore otherwise — the two paths revokeSessionsAfterReset takes,
// without its reset-specific wording. A store with neither is an error: a
// claim that cannot end the sessions is not made.
func (s *Service) revokeEverySession(ctx context.Context, user User) error {
	if bulk, ok := s.sessions.(UserSessionRevoker); ok {
		return bulk.RevokeSessionsForUser(ctx, user.ID, user.TenantID)
	}
	store, ok := s.sessions.(SessionAdminStore)
	if !ok {
		return errors.New("the session store implements neither UserSessionRevoker nor SessionAdminStore")
	}
	sessions, err := store.ListSessionsForUser(ctx, user.ID, user.TenantID)
	if err != nil {
		return err
	}
	var failed []error
	for _, session := range sessions {
		if session.RevokedAt != nil {
			continue
		}
		if err := store.RevokeSessionByID(ctx, session.ID); err != nil && !errors.Is(err, ErrSessionNotFound) {
			failed = append(failed, fmt.Errorf("session %s: %v", session.ID, err))
		}
	}
	return errors.Join(failed...)
}
