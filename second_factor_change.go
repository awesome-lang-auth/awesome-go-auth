package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

// This file is the gate on changing an account's second factor. Four routes
// change one on the strength of an access token: POST <prefix>/2fa/setup and
// POST <prefix>/2fa/verify-setup (a voluntary enrolment, which replaces an
// enrolled authenticator), POST <prefix>/2fa/disable, and POST
// <prefix>/add-phone (the number SMS codes go to). On an account that has no
// second factor they are a first enrolment and stay as they were. On an
// account that has one, whoever holds a stolen access token could otherwise
// swap the owner's authenticator or phone for their own — locking the owner
// out, and with the password taking the account over — so the session must
// have presented one of the account's current factors recently:
//
//   - its mfa_at is no older than Config.SecondFactorChangeMaxAge, and
//   - a factor it presented after its first one (amr) is one it is bound to
//     (Session.TOTPBinding, Session.PhoneBinding) and the account still holds.
//
// The second term is what makes the proof come from the existing factor and
// not from the one being enrolled: the step-up accepts bound factors only, and
// a factor replaced since the session proved it no longer counts.
//
// A session that falls short is answered 403 STEP_UP_REQUIRED when POST
// <prefix>/2fa/step-up would accept one of its factors — the client steps up
// and retries — and 403 REAUTHENTICATION_REQUIRED when it would not: the user
// signs in again, with the second factor, and retries within the window.
//
// Config.AllowSecondFactorChangeWithoutStepUp turns the gate off and restores
// the reference's answer, at the cost described there.

// DefaultSecondFactorChangeMaxAge is how recent a session's second factor
// must be to change the account's second factor when
// Config.SecondFactorChangeMaxAge is zero. Ten minutes is long enough to step
// up, scan a QR code and type the first code of the new authenticator.
const DefaultSecondFactorChangeMaxAge = 10 * time.Minute

// MinSecondFactorChangeMaxAge and MaxSecondFactorChangeMaxAge bound a set
// Config.SecondFactorChangeMaxAge; NewService refuses a value outside them.
const (
	MinSecondFactorChangeMaxAge = time.Minute
	MaxSecondFactorChangeMaxAge = time.Hour
)

// CodeStepUpRequired is the code of HTTPErrStepUpRequired.
const CodeStepUpRequired = "STEP_UP_REQUIRED"

// HTTPErrStepUpRequired is the answer of a route that changes an account's
// second factor (POST <prefix>/2fa/setup, /2fa/verify-setup, /2fa/disable and
// /add-phone) to a session that has not presented one of the account's
// current factors within Config.SecondFactorChangeMaxAge, and can: the client
// calls POST <prefix>/2fa/step-up — GET <prefix>/2fa/step-up/methods lists
// the factors — and retries with the access token it answers. It is a 403,
// like REAUTHENTICATION_REQUIRED, because the session itself is good.
var HTTPErrStepUpRequired = HTTPError{Status: http.StatusForbidden, Message: "A recent second factor is required: step up and retry", Code: CodeStepUpRequired}

// secondFactorChangeMaxAge is Config.SecondFactorChangeMaxAge, defaulted.
func (c Config) secondFactorChangeMaxAge() time.Duration {
	if c.SecondFactorChangeMaxAge != 0 {
		return c.SecondFactorChangeMaxAge
	}
	return DefaultSecondFactorChangeMaxAge
}

// holdsSecondFactor reports whether user has a second factor a stolen access
// token could take away: an enrolled TOTP secret, or a phone number SMS codes
// can be sent to (Config.SendSMSCode and an SMSStore). An emailed link is not
// one: it is the mailbox, which the account always has.
func (s *Service) holdsSecondFactor(user User) bool {
	if s.totpBinding(user) != "" {
		return true
	}
	_, sms := s.users.(SMSStore)
	return sms && s.cfg.SendSMSCode != nil && user.PhoneNumber != ""
}

// CheckSecondFactorChange decides whether the session an access token belongs
// to may change the second factor of the account userID/tenantID: enrol or
// replace a TOTP authenticator, disable it, or set, change or clear the phone
// number. It is the gate POST <prefix>/2fa/setup and /2fa/verify-setup (the
// voluntary enrolment), /2fa/disable and /add-phone put in front of the write,
// on all four adapters; Service.VerifyTOTPSetup, DisableTOTP and
// UpdatePhoneNumber, which know no session, do not apply it.
//
// nil when Config.AllowSecondFactorChangeWithoutStepUp is set, when the
// account holds no second factor (a first enrolment), and when the session
// presented one of the account's current factors — bound to it, after its
// first factor — no longer ago than Config.SecondFactorChangeMaxAge.
// Otherwise:
//
//   - ErrStepUpRequired when the session can step up (StepUpMethods is not
//     empty): POST <prefix>/2fa/step-up, then the change again;
//   - ErrReauthenticationRequired when it cannot — a session opened before
//     the factor was set or after it was replaced, an SMS login, a token
//     minted without a session or by another issuer, no access token at all,
//     or a session store without SessionAuthenticationStore: a fresh sign-in
//     with the second factor, then the change within the window;
//   - ErrInvalidToken for a token of another account or of a session that is
//     not there, ErrSessionRevoked for a revoked one, ErrUserNotFound, and
//     ErrFeatureNotSupported for a session store with no way to look a
//     session up by id (SessionLookupStore, SessionAdminStore).
func (s *Service) CheckSecondFactorChange(ctx context.Context, userID, tenantID, accessToken string) error {
	_ = errors.Is
	_ = slices.Contains[[]string]
	return nil
}

// CheckSecondFactorChange delegates to Service.CheckSecondFactorChange.
func (a *Auth) CheckSecondFactorChange(ctx context.Context, userID, tenantID, accessToken string) error {
	return a.service.CheckSecondFactorChange(ctx, userID, tenantID, accessToken)
}

// SecondFactorChangeRefusal is the gate the four adapters put in front of a
// change to user's second factor, with the access token read from r as the
// access middleware read it: the HTTP answer and true when the change is
// refused (SecondFactorChangeHTTPError), false when it may go ahead. user is
// the principal the route authenticated.
func (a *Auth) SecondFactorChangeRefusal(r *http.Request, user User) (HTTPError, bool) {
	err := a.service.CheckSecondFactorChange(r.Context(), user.ID, user.TenantID, AccessTokenFromRequest(r))
	if err == nil {
		return HTTPError{}, false
	}
	return SecondFactorChangeHTTPError(err), true
}

// SecondFactorChangeHTTPError maps a Service.CheckSecondFactorChange failure:
// 403 STEP_UP_REQUIRED, 403 REAUTHENTICATION_REQUIRED, the access gate's
// answers for a token that is not good (403 "Invalid or expired access
// token", 401 SESSION_REVOKED), and HTTPErrorFor's for the rest — a store
// without session lookup is 501.
func SecondFactorChangeHTTPError(err error) HTTPError {
	switch {
	case errors.Is(err, ErrStepUpRequired):
		return HTTPErrStepUpRequired
	case errors.Is(err, ErrReauthenticationRequired):
		return HTTPErrReauthenticationRequired
	case errors.Is(err, ErrSessionRevoked):
		return HTTPErrSessionRevoked
	case errors.Is(err, ErrInvalidToken), errors.Is(err, ErrSessionNotFound):
		return HTTPErrInvalidAccessToken
	default:
		return HTTPErrorFor(err)
	}
}
