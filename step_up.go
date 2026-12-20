package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// This file is the session step-up: POST <prefix>/2fa/step-up re-proves a
// second factor on a session that is already open — no new login, no new
// session, no new refresh token — and moves the session's mfa_at to now, so a
// sensitive action that wants a recent second factor can ask for one on the
// spot. GET <prefix>/2fa/step-up/methods says which factors the session can
// use, so a client can offer the choice.
//
// Not to be confused with the login challenge's "step-up token"
// (StepUpSubject, HTTPErrInvalidStepUpToken), which is the tempToken a
// password login hands out before the second factor: that one opens a
// session, this one re-proves a factor on one.
//
// Three properties make the moved mfa_at worth trusting, and each is pinned by
// a test:
//
//   - The factor is one the session was bound to when it opened
//     (Session.TOTPBinding, Session.PhoneBinding). Whoever holds a session's
//     access token can enrol the first TOTP secret of an account with no
//     second factor (/2fa/setup) or set its phone number (/add-phone), and,
//     under Config.AllowSecondFactorChangeWithoutStepUp, replace either
//     (second_factor_change.go); a code of that factor proves nothing the
//     token did not, so it is answered 403 REAUTHENTICATION_REQUIRED before
//     any code is checked or any SMS sent.
//   - Codes are budgeted per session (StepUpFailureLimit): each attempt is
//     counted before its code is checked, and the wrong code that reaches the
//     limit revokes the session.
//   - The write touches only what it owns (SessionAuthenticationStore), so a
//     concurrent refresh-token rotation or logout is never undone.

// Paths below the mount prefix. Exported because the four adapters mount them,
// the OpenAPI generator describes them and the conformance suite replays them.
const (
	// StepUpRoute is POST <prefix>/2fa/step-up.
	StepUpRoute = "/2fa/step-up"
	// StepUpMethodsRoute is GET <prefix>/2fa/step-up/methods.
	StepUpMethodsRoute = "/2fa/step-up/methods"
)

// StepUpFailureLimit is how many codes POST <prefix>/2fa/step-up checks on one
// session without accepting one: the wrong code that reaches it revokes the
// session, and no attempt past it is checked. A step-up presents a code on the
// strength of an access token alone, so without a budget the route would be an
// oracle that whoever holds a stolen token could query for as long as the
// token lives. Five in a row is more than a person mistyping makes, and gives
// a guesser of a six-digit code odds of a few in a hundred thousand before the
// session, and the stolen token's refresh, are gone. An accepted code resets
// the count; TOTP and SMS attempts share it. Sending an SMS code does not
// count.
const StepUpFailureLimit = 5

// SessionAuthenticationStore records a second factor on a session without
// rewriting the rest of its row. It is optional: POST <prefix>/2fa/step-up and
// GET <prefix>/2fa/step-up/methods need it and answer 501 without it.
//
// It is a seam of its own rather than UpdateSession because the step-up races
// the two routes that write the same row. A step-up that read the row,
// verified the code and wrote the whole row back would put back a
// refresh-token hash a concurrent POST /refresh had just rotated out —
// reviving a spent refresh token — or clear the RevokedAt a concurrent logout
// had just set, resurrecting the session. Writing only its own fields closes
// both.
//
// What an implementor owes, each method as one atomic operation:
//
//   - RecordSecondFactor: the session with sessionID that is not revoked has
//     its AuthMethods replaced by methods, its MFAAt set to at and its
//     StepUpAttempts reset to zero; nothing else changes. The updated session
//     is returned.
//   - RecordStepUpAttempt: the session with sessionID that is not revoked has
//     its StepUpAttempts incremented and, when the new count exceeds limit,
//     its RevokedAt set to at, in the same step; nothing else changes. The
//     updated session is returned, so the caller reads the count and the
//     revocation off it. Counting and revoking in one step is what makes the
//     budget hold against concurrent guesses: each one gets a count of its
//     own, and none past the limit is checked at all.
//   - For both, a session that is not there is ErrSessionNotFound, and a
//     revoked one is ErrSessionRevoked — decided in the same atomic step as the
//     write, so that a revocation that wins the race is never undone. On
//     DynamoDB each is one UpdateItem with a condition on the item existing
//     and carrying no revocation, and ReturnValues ALL_NEW: the attempt an
//     ADD, and the revocation a second conditional UpdateItem the method
//     issues when the count came back over the limit.
//
// A store that implements it persists Session.MFAAt, Session.TOTPBinding,
// Session.PhoneBinding and Session.StepUpAttempts with the rest of the row, as
// it does AuthMethods. Its UpdateSession — which Service.Refresh calls with the
// row it read, rotated — should leave AuthMethods, MFAAt and StepUpAttempts as
// stored: a write-back of the copy a refresh read would otherwise undo a
// step-up that landed in between (which fails closed: mfa_at goes back) or
// reset the attempt count (which does not). MemorySessionStore does both.
type SessionAuthenticationStore interface {
	RecordSecondFactor(ctx context.Context, sessionID string, methods []string, at time.Time) (Session, error)
	RecordStepUpAttempt(ctx context.Context, sessionID string, limit int, at time.Time) (Session, error)
}

// The fingerprints of the factors a session is bound to. Keyed with
// Config.Secret, so the session store holds nothing an offline guess at a
// weak TOTP secret or at a phone number could be checked against; a rotation
// of Config.Secret therefore ends every session's ability to step up, which
// then takes a fresh sign-in.
const (
	totpBindingContext  = "awesome-go-auth/session-totp-binding/v1\x00"
	phoneBindingContext = "awesome-go-auth/session-phone-binding/v1\x00"
)

// stepUpBindings are the Session.TOTPBinding and Session.PhoneBinding of a
// session user opens now: a fingerprint of the TOTP secret the user has
// enrolled and of the phone number on the account, each empty when there is
// none. The phone number is fingerprinted as stored, untrimmed, as
// /sms/send reads it.
func (s *Service) stepUpBindings(user User) (totp, phone string) {
	return s.totpBinding(user), s.phoneBinding(user)
}

func (s *Service) totpBinding(user User) string {
	if !user.IsTOTPEnabled || strings.TrimSpace(user.TOTPSecret) == "" {
		return ""
	}
	return sign(totpBindingContext+user.TOTPSecret, s.cfg.Secret)
}

func (s *Service) phoneBinding(user User) string {
	if user.PhoneNumber == "" {
		return ""
	}
	return sign(phoneBindingContext+user.PhoneNumber, s.cfg.Secret)
}

// Step-up failures with no sentinel of their own. They are unexported because
// they exist only to be mapped by StepUpHTTPError; each wraps the sentinel a
// caller that does not care about the detail tests for.
var (
	// errStepUpMethod is a method that is neither TwoFactorMethodTOTP nor
	// TwoFactorMethodSMS.
	errStepUpMethod = fmt.Errorf("%w: step-up method must be %q or %q", ErrInvalidInput, TwoFactorMethodTOTP, TwoFactorMethodSMS)
	// errStepUpCodeRequired is a verification with no code.
	errStepUpCodeRequired = fmt.Errorf("%w: step-up code is required", ErrInvalidInput)
	// errStepUpPhoneNotSet is an SMS step-up for an account with no phone
	// number.
	errStepUpPhoneNotSet = fmt.Errorf("%w: no phone number on the account", ErrInvalidCredentials)
	// errStepUpSMSCode is a wrong SMS code, told apart from a wrong TOTP code
	// because the two routes they mirror answer them with different messages.
	errStepUpSMSCode = fmt.Errorf("%w: sms", ErrInvalidCode)
)

// stepUpTarget is the session a step-up acts on, validated, with its user
// re-read and the store seam that will record the factor.
type stepUpTarget struct {
	recorder SessionAuthenticationStore
	session  Session
	user     User
}

// stepUpTarget resolves the session an access token belongs to. The session
// is validated whatever Config.SessionCheckOn says — a step-up is about to
// write to it — so a revoked one is ErrSessionRevoked, and a missing, expired
// or mismatched one ErrInvalidToken. The user is re-read, because the factors
// to check are the account's current ones. A session store without
// SessionAuthenticationStore, or with no way to look a session up by id, is
// ErrFeatureNotSupported.
func (s *Service) stepUpTarget(ctx context.Context, accessToken string) (stepUpTarget, error) {
	claims, err := s.parseToken(accessToken, "access")
	if err != nil {
		return stepUpTarget{}, err
	}
	if claims.Sid == "" {
		return stepUpTarget{}, ErrInvalidToken
	}
	recorder, ok := s.sessions.(SessionAuthenticationStore)
	if !ok {
		return stepUpTarget{}, ErrFeatureNotSupported
	}
	session, supported, err := s.lookupSession(ctx, claims.Sid, claims.Sub, claims.Tid)
	switch {
	case !supported:
		return stepUpTarget{}, ErrFeatureNotSupported
	case errors.Is(err, ErrSessionNotFound):
		return stepUpTarget{}, ErrInvalidToken
	case err != nil:
		return stepUpTarget{}, fmt.Errorf("auth: step-up: read session: %w", err)
	}
	if err := s.validateSessionState(session, claims); err != nil {
		return stepUpTarget{}, err
	}
	user, err := s.users.GetUserByID(ctx, claims.Sub, claims.Tid)
	if err != nil {
		return stepUpTarget{}, userLookupError(err)
	}
	return stepUpTarget{recorder: recorder, session: session, user: user}, nil
}

// stepUpRefusal reports why t's session cannot step up with method, or nil
// when it can. It is the one predicate both the step-up and the methods list
// use, so the list never offers a factor the step-up would refuse.
//
// In order: the deployment must be able to use the factor at all (SMS
// configured, a store that holds SMS codes); the account must hold it (an
// enrolled TOTP secret, a phone number); the factor must not be the session's
// own first factor, which it would only prove again; and it must be the one
// the session is bound to. The last two are ErrReauthenticationRequired.
func (s *Service) stepUpRefusal(t stepUpTarget, method string) error {
	var amr, binding, current string
	switch method {
	case TwoFactorMethodTOTP:
		if !t.user.IsTOTPEnabled || strings.TrimSpace(t.user.TOTPSecret) == "" {
			return ErrInvalidCredentials
		}
		amr, binding, current = AMROTP, t.session.TOTPBinding, s.totpBinding(t.user)
	case TwoFactorMethodSMS:
		if s.cfg.SendSMSCode == nil {
			return ErrSMSNotConfigured
		}
		if _, ok := s.users.(SMSStore); !ok {
			return ErrFeatureNotSupported
		}
		if t.user.PhoneNumber == "" {
			return errStepUpPhoneNotSet
		}
		amr, binding, current = AMRSMS, t.session.PhoneBinding, s.phoneBinding(t.user)
	default:
		return errStepUpMethod
	}
	if len(t.session.AuthMethods) > 0 && t.session.AuthMethods[0] == amr {
		return ErrReauthenticationRequired
	}
	if binding == "" || !secureEqual(binding, current) {
		return ErrReauthenticationRequired
	}
	return nil
}

// normalizeStepUpMethod lowercases and trims a requested method.
func normalizeStepUpMethod(method string) string {
	return strings.ToLower(strings.TrimSpace(method))
}

// StepUpMethods lists the factors the session an access token belongs to can
// step up with: TwoFactorMethodTOTP and TwoFactorMethodSMS, in that order,
// each when POST <prefix>/2fa/step-up would accept it — the deployment can use
// it, the account holds it, it is not the session's own first factor, and it
// is the one the session is bound to. The list is empty, not nil, when there
// is none; the session's user then signs in again to step up. It is GET
// <prefix>/2fa/step-up/methods.
//
// The errors are the step-up's: ErrInvalidToken, ErrSessionRevoked,
// ErrUserNotFound, and ErrFeatureNotSupported for a store without the seam.
func (s *Service) StepUpMethods(ctx context.Context, accessToken string) ([]string, error) {
	t, err := s.stepUpTarget(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	methods := make([]string, 0, 2)
	for _, method := range []string{TwoFactorMethodTOTP, TwoFactorMethodSMS} {
		if s.stepUpRefusal(t, method) == nil {
			methods = append(methods, method)
		}
	}
	return methods, nil
}

// SendStepUpSMS texts a one-time code to the phone number the session an
// access token belongs to is bound to, for a later StepUp with
// TwoFactorMethodSMS. It is POST <prefix>/2fa/step-up with {"method":"sms"}
// and no code.
//
// It refuses what StepUp would refuse before checking a code —
// ErrSMSNotConfigured without Config.SendSMSCode, a phone-less account, a
// session whose first factor is SMS or whose bound number is not the
// account's current one (ErrReauthenticationRequired) — so no code is ever
// sent to a number the session is not bound to. The code is stored in the
// account's SMS-code slot (SMSStore), with the SMSCodeTTL expiry, but under a
// hash scoped to this session (stepUpSMSScope): only this session's step-up
// accepts it, and a code POST <prefix>/sms/send texted never steps up. Sending
// one replaces the other, as the slot is one. A send does not count against
// StepUpFailureLimit; throttling sends is HTTPConfig.RateLimiter's job, which
// the adapters put in front of the route.
func (s *Service) SendStepUpSMS(ctx context.Context, accessToken string) error {
	t, err := s.stepUpTarget(ctx, accessToken)
	if err != nil {
		return err
	}
	if err := s.stepUpRefusal(t, TwoFactorMethodSMS); err != nil {
		return err
	}
	ss, _ := s.users.(SMSStore)
	if _, err := s.sendSMSCodeTo(ctx, ss, t.user, stepUpSMSScope(t.session.ID)); err != nil {
		return err
	}
	return nil
}

// StepUp re-verifies a second factor of the session an access token belongs
// to, records it — mfa_at moves to now and amr gains the factor (AMROTP or
// AMRSMS) — and mints a fresh access token carrying the new claims. It is POST
// <prefix>/2fa/step-up with a method and a code: method is TwoFactorMethodTOTP
// (a code of the enrolled authenticator) or TwoFactorMethodSMS (the code
// SendStepUpSMS texted).
//
// Only the access token is minted: the refresh token and the session's
// lifetime are untouched, and the next refresh carries the new mfa_at forward
// because it mints from the row this call wrote. The returned AuthTokens has
// no RefreshToken.
//
// The session is validated whatever Config.SessionCheckOn says (stepUpTarget).
// The factor must be one the session can use (stepUpRefusal): an unknown
// method is ErrInvalidInput, a factor the account does not hold
// ErrInvalidCredentials, SMS on a deployment without it ErrSMSNotConfigured,
// and a factor that is the session's first, or not the one it is bound to,
// ErrReauthenticationRequired — whatever code comes with it, because whoever
// holds the session's access token can enrol a TOTP secret or change the
// phone number, and a code of that factor proves nothing the token did not.
//
// Every attempt that gets that far counts against the session's budget
// before its code is checked (SessionAuthenticationStore.RecordStepUpAttempt),
// and an accepted code resets the count. A wrong code is ErrInvalidCode; the
// wrong code that reaches StepUpFailureLimit revokes the session and is
// ErrSessionRevoked, as is every step-up after it. A TOTP code is checked as
// /2fa/verify checks it, with the same tolerance and, as there, no replay
// cache; an SMS code must be one SendStepUpSMS sent for this session, and is
// spent, as /sms/verify spends its own.
//
// It raises no event. A step-up is not a login, and neither tree has a
// publication point for it. The one exception is a session the last wrong code
// ends, which Config.SessionRevokedEvents announces as any other ended session.
func (s *Service) StepUp(ctx context.Context, accessToken, method, code string) (AuthTokens, error) {
	method = normalizeStepUpMethod(method)
	code = strings.TrimSpace(code)
	if method != TwoFactorMethodTOTP && method != TwoFactorMethodSMS {
		return AuthTokens{}, errStepUpMethod
	}
	if code == "" {
		return AuthTokens{}, errStepUpCodeRequired
	}
	t, err := s.stepUpTarget(ctx, accessToken)
	if err != nil {
		return AuthTokens{}, err
	}
	// Before the code is looked at, so that a factor the session is not bound
	// to is never worth a guess, and never costs the session its budget either.
	if err := s.stepUpRefusal(t, method); err != nil {
		return AuthTokens{}, err
	}
	// The attempt is counted before the code is checked, so that concurrent
	// guesses cannot all be checked against the one try the budget has left:
	// each gets a count of its own, and one past the limit revokes the session
	// instead of being checked.
	now := s.now()
	attempt, err := t.recorder.RecordStepUpAttempt(ctx, t.session.ID, StepUpFailureLimit, now)
	switch {
	case errors.Is(err, ErrSessionRevoked):
		return AuthTokens{}, ErrSessionRevoked
	case errors.Is(err, ErrSessionNotFound):
		return AuthTokens{}, ErrInvalidToken
	case err != nil:
		return AuthTokens{}, fmt.Errorf("auth: step-up: count attempt: %w", err)
	case attempt.RevokedAt != nil:
		s.logf("auth: step-up: session %q of user %q revoked: attempt %d is past the budget of %d", t.session.ID, t.user.ID, attempt.StepUpAttempts, StepUpFailureLimit)
		s.publishSessionsRevoked(ctx, t.user.ID, SessionRevokedByStepUpBudget, t.session.ID)
		return AuthTokens{}, ErrSessionRevoked
	}
	amr, wrong, err := s.checkStepUpCode(ctx, t, method, code, now)
	if err != nil {
		return AuthTokens{}, err
	}
	if wrong != nil {
		if attempt.StepUpAttempts < StepUpFailureLimit {
			return AuthTokens{}, wrong
		}
		// That was the last try the budget held: end the session now rather
		// than at its next attempt. The count goes past the limit, which is
		// what revokes; a session revoked meanwhile is just as ended.
		if _, err := t.recorder.RecordStepUpAttempt(ctx, t.session.ID, StepUpFailureLimit, now); err != nil &&
			!errors.Is(err, ErrSessionRevoked) && !errors.Is(err, ErrSessionNotFound) {
			return AuthTokens{}, fmt.Errorf("auth: step-up: revoke after the last attempt: %w", err)
		}
		s.logf("auth: step-up: session %q of user %q revoked after %d wrong codes", t.session.ID, t.user.ID, StepUpFailureLimit)
		s.publishSessionsRevoked(ctx, t.user.ID, SessionRevokedByStepUpBudget, t.session.ID)
		return AuthTokens{}, ErrSessionRevoked
	}
	updated, err := t.recorder.RecordSecondFactor(ctx, t.session.ID, withMethod(t.session.AuthMethods, amr), now)
	switch {
	case errors.Is(err, ErrSessionRevoked):
		return AuthTokens{}, ErrSessionRevoked
	case errors.Is(err, ErrSessionNotFound):
		return AuthTokens{}, ErrInvalidToken
	case err != nil:
		return AuthTokens{}, fmt.Errorf("auth: step-up: record second factor: %w", err)
	}
	access, _, err := s.mintToken(ctx, t.user, updated.ID, "access", s.cfg.AccessTokenTTL, sessionAuthClaims(updated))
	if err != nil {
		return AuthTokens{}, err
	}
	return AuthTokens{AccessToken: access, ExpiresIn: s.cfg.AccessTokenTTL}, nil
}

// stepUpSMSScope is the scope a step-up SMS code is stored under
// (smsCodeHash): it names the session that asked for it.
//
// The binding is checked against the number on the account at verify time,
// and the account's SMS code can be sent to whatever number is on it when
// POST <prefix>/sms/send is called — a public route. Without the scope, a
// stolen access token could point the phone at a number of its own
// (/add-phone), have /sms/send text the code there, point the phone back and
// step up with that code. Scoped, a code is accepted only by the session that
// had it sent, after the binding was checked; a /sms/send code never steps up,
// and a step-up code never opens a session on /sms/verify.
func stepUpSMSScope(sessionID string) string {
	return "awesome-go-auth/step-up-sms/v1\x00" + sessionID + "\x00"
}

// checkStepUpCode checks code for method against the session's user. It
// returns the amr value of the factor when the code is right, a non-nil wrong
// (ErrInvalidCode for TOTP, errStepUpSMSCode for SMS) when it is not, and err
// only for a store that failed while spending an SMS code.
func (s *Service) checkStepUpCode(ctx context.Context, t stepUpTarget, method, code string, now time.Time) (amr string, wrong, err error) {
	user := t.user
	switch method {
	case TwoFactorMethodTOTP:
		if !validateTOTPCode(user.TOTPSecret, code, now) {
			return "", ErrInvalidCode, nil
		}
		return AMROTP, nil, nil
	case TwoFactorMethodSMS:
		ss, _ := s.users.(SMSStore)
		if _, err := s.consumeScopedSMSCode(ctx, ss, user, stepUpSMSScope(t.session.ID), code); err != nil {
			if errors.Is(err, ErrInvalidCode) {
				return "", errStepUpSMSCode, nil
			}
			return "", nil, fmt.Errorf("auth: step-up: spend sms code: %w", err)
		}
		return AMRSMS, nil, nil
	}
	return "", errStepUpMethod, nil
}

// StepUpMethods delegates to Service.StepUpMethods.
func (a *Auth) StepUpMethods(ctx context.Context, accessToken string) ([]string, error) {
	return a.service.StepUpMethods(ctx, accessToken)
}

// SendStepUpSMS delegates to Service.SendStepUpSMS.
func (a *Auth) SendStepUpSMS(ctx context.Context, accessToken string) error {
	return a.service.SendStepUpSMS(ctx, accessToken)
}

// StepUp delegates to Service.StepUp.
func (a *Auth) StepUp(ctx context.Context, accessToken, method, code string) (AuthTokens, error) {
	return a.service.StepUp(ctx, accessToken, method, code)
}

// The step-up's own error codes.
const (
	// CodeReauthenticationRequired is the code of
	// HTTPErrReauthenticationRequired.
	CodeReauthenticationRequired = "REAUTHENTICATION_REQUIRED"
	// CodeStepUpMethodInvalid is the code of HTTPErrStepUpMethodInvalid.
	CodeStepUpMethodInvalid = "STEP_UP_METHOD_INVALID"
	// CodeStepUpCodeRequired is the code of HTTPErrStepUpCodeRequired.
	CodeStepUpCodeRequired = "STEP_UP_CODE_REQUIRED"
)

var (
	// HTTPErrReauthenticationRequired is the step-up's answer for a factor the
	// session may not step up with (ErrReauthenticationRequired). It is a 403
	// rather than a 401: the session is still good for everything it was good
	// for, and only a fresh sign-in — whose session is bound to the account's
	// current factors — yields one that can step up with this factor.
	HTTPErrReauthenticationRequired = HTTPError{Status: http.StatusForbidden, Message: "Sign in again to use this second factor", Code: CodeReauthenticationRequired}
	// HTTPErrStepUpMethodInvalid is a step-up body whose method is neither
	// "totp" nor "sms" (and that carries no totpCode).
	HTTPErrStepUpMethodInvalid = HTTPError{Status: http.StatusBadRequest, Message: `method must be "totp" or "sms"`, Code: CodeStepUpMethodInvalid}
	// HTTPErrStepUpCodeRequired is a TOTP step-up body with no code.
	HTTPErrStepUpCodeRequired = HTTPError{Status: http.StatusBadRequest, Message: "code is required", Code: CodeStepUpCodeRequired}
)

// StepUpHTTPError maps a failure of Service.StepUp, Service.SendStepUpSMS or
// Service.StepUpMethods. The credential failures are the access gate's own
// answers — the route authenticates itself, as GET /me does — and the factor
// failures are the matching login routes': no TOTP enrolled is /2fa/verify's
// 400 "User not found or 2FA not set up", a wrong TOTP code its 401 "Invalid
// TOTP code"; no phone is /sms/send's 400 PHONE_NOT_SET, SMS unconfigured its
// 500 SMS_NOT_CONFIGURED, a wrong SMS code /sms/verify's 401 "Invalid or
// expired SMS code". A factor the session may not step up with is 403
// REAUTHENTICATION_REQUIRED, and the wrong code that exhausts the session's
// budget is 401 SESSION_REVOKED. A store without the seam is 501.
func StepUpHTTPError(err error) HTTPError {
	switch {
	case errors.Is(err, ErrReauthenticationRequired):
		return HTTPErrReauthenticationRequired
	case errors.Is(err, ErrSessionRevoked):
		return HTTPErrSessionRevoked
	case errors.Is(err, ErrInvalidToken), errors.Is(err, ErrSessionNotFound):
		return HTTPErrInvalidAccessToken
	case errors.Is(err, errStepUpMethod):
		return HTTPErrStepUpMethodInvalid
	case errors.Is(err, errStepUpCodeRequired):
		return HTTPErrStepUpCodeRequired
	case errors.Is(err, errStepUpSMSCode):
		return HTTPErrInvalidSMSCode
	case errors.Is(err, ErrInvalidCode):
		return HTTPErrInvalidTOTPCode
	case errors.Is(err, errStepUpPhoneNotSet):
		return HTTPErrPhoneNotSet
	case errors.Is(err, ErrUserNotFound):
		// Before ErrInvalidCredentials, which it matches.
		return HTTPErrUserNotFound
	case errors.Is(err, ErrInvalidCredentials):
		return HTTPErrTOTPNotSetUp
	default:
		return HTTPErrorFor(err)
	}
}

// StepUpRequest is the body of POST <prefix>/2fa/step-up.
//
//	{"method":"totp","code":"123456"}  verify a TOTP code
//	{"method":"sms"}                   text a code to the bound phone
//	{"method":"sms","code":"123456"}   verify that code
//	{"totpCode":"123456"}              verify a TOTP code, as /2fa/verify names it
//
// Method is matched case-insensitively. TOTPCode is read only when Method is
// empty or "totp" and Code is empty.
type StepUpRequest struct {
	Method   string `json:"method"`
	Code     string `json:"code"`
	TOTPCode string `json:"totpCode"`
}

// Resolve returns the method and code the request asks for, applying the
// totpCode spelling: a body with no method and a totpCode is a TOTP step-up.
func (r StepUpRequest) Resolve() (method, code string) {
	method = normalizeStepUpMethod(r.Method)
	code = strings.TrimSpace(r.Code)
	if code == "" && (method == "" || method == TwoFactorMethodTOTP) && strings.TrimSpace(r.TOTPCode) != "" {
		return TwoFactorMethodTOTP, strings.TrimSpace(r.TOTPCode)
	}
	return method, code
}

// SendsSMS reports whether the request asks for an SMS code to be sent rather
// than for a code to be verified: method "sms" and no code.
func (r StepUpRequest) SendsSMS() bool {
	method, code := r.Resolve()
	return method == TwoFactorMethodSMS && code == ""
}

// ServeStepUp is the body of POST <prefix>/2fa/step-up for the four adapters,
// which decode req and mount the route behind the access middleware: it
// turns req into a send or a verification and writes the answer. The access
// token is read from r as the access middleware read it.
//
//   - a send answers 200 {"success":true,"codeSent":true}, and no token;
//   - a verification answers WriteAccessToken's body;
//   - a failure answers StepUpHTTPError's.
func (a *Auth) ServeStepUp(cfg HTTPConfig, w http.ResponseWriter, r *http.Request, req StepUpRequest) {
	token := AccessTokenFromRequest(r)
	if req.SendsSMS() {
		if err := a.SendStepUpSMS(r.Context(), token); err != nil {
			WriteHTTPError(w, StepUpHTTPError(err))
			return
		}
		WriteSuccess(w, http.StatusOK, map[string]any{"codeSent": true})
		return
	}
	method, code := req.Resolve()
	tokens, err := a.StepUp(r.Context(), token, method, code)
	if err != nil {
		WriteHTTPError(w, StepUpHTTPError(err))
		return
	}
	cfg.WriteAccessToken(w, r, http.StatusOK, tokens)
}

// ServeStepUpMethods is the body of GET <prefix>/2fa/step-up/methods for the
// four adapters: 200 {"success":true,"available2faMethods":[…]} — the factors
// StepUpMethods lists, an empty array when there is none — or
// StepUpHTTPError's answer.
func (a *Auth) ServeStepUpMethods(w http.ResponseWriter, r *http.Request) {
	methods, err := a.StepUpMethods(r.Context(), AccessTokenFromRequest(r))
	if err != nil {
		WriteHTTPError(w, StepUpHTTPError(err))
		return
	}
	WriteSuccess(w, http.StatusOK, map[string]any{"available2faMethods": methods})
}

// WriteAccessToken delivers a re-minted access token and nothing else: the
// access cookie in cookie mode, or a top-level accessToken in bearer mode,
// beside {"success":true}. It is WriteTokens for the one route that does not
// rotate the refresh token, which WriteTokens would otherwise overwrite with an
// empty cookie.
func (c HTTPConfig) WriteAccessToken(w http.ResponseWriter, r *http.Request, status int, tokens AuthTokens) {
	body := successBody(nil)
	if IsBearerRequest(r) {
		body["accessToken"] = tokens.AccessToken
		WriteJSON(w, status, body)
		return
	}
	cookies := c.Cookies
	if cookies.AccessTokenMaxAge <= 0 && tokens.ExpiresIn > 0 {
		cookies.AccessTokenMaxAge = tokens.ExpiresIn
	}
	cookies.SetAccessTokenCookie(w, tokens.AccessToken)
	WriteJSON(w, status, body)
}
