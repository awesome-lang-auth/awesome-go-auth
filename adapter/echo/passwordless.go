package echo

import (
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
	auth "github.com/nik2208/awesome-go-auth"
)

// The passwordless entry points and the TOTP second factor: wire-contract §3.
// The branching, the literals and the sentinel mappings live in the root
// package, so these closures are the Echo plumbing and nothing else.
//
// SendMagicLink and SendSMSCode return the credential they minted and these
// handlers drop it: putting it in the response body would turn a second factor
// into no factor at all. The service delivers it through the senders on Config
// (see delivery.go); the send routes owe that seam only the /sms/send precheck.
//
// Bodies are decoded with auth.DecodeOptionalJSON, the decoder every body-reading
// route of the four adapters shares, rather than echo's Bind: an absent body is
// a body with every field omitted, as express.json() leaves req.body as {}, and
// malformed JSON is 400 INVALID_BODY whatever the Content-Type says.

func (ad *Adapter) magicLinkSend(c echo.Context) error {
	var req struct {
		Email     string `json:"email"`
		Mode      string `json:"mode"`
		TempToken string `json:"tempToken"`
		TenantID  string `json:"tenantId"`
		EmailLang string `json:"emailLang"`
	}
	if !auth.DecodeOptionalJSON(c.Response(), c.Request(), &req) {
		return nil
	}
	email, tenantID := req.Email, req.TenantID
	if auth.TwoFactorMode(req.Mode) {
		subject, herr, ok := ad.auth.StepUpSubject(req.TempToken, auth.HTTPErrTempTokenRequired, auth.HTTPErrInvalidTempToken)
		if !ok {
			auth.WriteHTTPError(c.Response(), herr)
			return nil
		}
		// The address comes from the step-up token; an email in the body is
		// ignored, so a caller holding a tempToken cannot redirect the link.
		user, err := ad.auth.FindUser(c.Request().Context(), subject.UserID, "", subject.TenantID)
		if err != nil {
			auth.WriteHTTPError(c.Response(), auth.HTTPErrUserNotFound)
			return nil
		}
		email, tenantID = user.Email, user.TenantID
	} else if strings.TrimSpace(email) == "" {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrPasswordlessEmailRequired)
		return nil
	}
	// The link base and language are resolved the same way in both modes
	// (auth.router.ts:1104, 1114); see the net/http handler.
	in := auth.MagicLinkSendInput{
		Email:    email,
		TenantID: tenantID,
		LinkBase: ad.linkBase(c.Request()),
		Lang:     req.EmailLang,
	}
	if _, err := ad.auth.SendMagicLink(c.Request().Context(), in); err != nil {
		auth.WriteServiceError(c.Response(), err)
		return nil
	}
	auth.WriteSuccess(c.Response(), http.StatusOK, nil)
	return nil
}

func (ad *Adapter) magicLinkVerify(c echo.Context) error {
	var req struct {
		Token     string `json:"token"`
		Mode      string `json:"mode"`
		TempToken string `json:"tempToken"`
	}
	if !auth.DecodeOptionalJSON(c.Response(), c.Request(), &req) {
		return nil
	}
	in := auth.MagicLinkVerifyInput{Token: req.Token}
	var tokens auth.AuthTokens
	var err error
	if auth.TwoFactorMode(req.Mode) {
		subject, herr, ok := ad.auth.StepUpSubject(req.TempToken, auth.HTTPErrTempTokenRequired, auth.HTTPErrInvalidTempToken)
		if !ok {
			auth.WriteHTTPError(c.Response(), herr)
			return nil
		}
		// The service compares the ids, so a link belonging to another user is
		// refused before any session exists; comparing them here would answer 401
		// and still leave the owner with a session.
		_, tokens, err = ad.auth.CompleteMagicLinkChallenge(c.Request().Context(), subject, in.Token)
	} else {
		_, tokens, err = ad.auth.VerifyMagicLink(c.Request().Context(), in)
	}
	if err != nil {
		auth.WriteHTTPError(c.Response(), auth.MagicLinkVerifyHTTPError(err))
		return nil
	}
	ad.cfg.WriteTokens(c.Response(), c.Request(), http.StatusOK, tokens, nil)
	return nil
}

func (ad *Adapter) smsSend(c echo.Context) error {
	// First, before the body is even read: the reference checks config.sms at the
	// top of this route, so an unconfigured deployment answers 500 rather than
	// the 200 an unknown address would otherwise get. See Auth.SMSConfigured.
	if !ad.auth.SMSConfigured() {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrSMSNotConfigured)
		return nil
	}
	var req struct {
		UserID    string `json:"userId"`
		Email     string `json:"email"`
		Mode      string `json:"mode"`
		TempToken string `json:"tempToken"`
		TenantID  string `json:"tenantId"`
	}
	if !auth.DecodeOptionalJSON(c.Response(), c.Request(), &req) {
		return nil
	}
	userID, tenantID := strings.TrimSpace(req.UserID), req.TenantID
	switch {
	case auth.TwoFactorMode(req.Mode):
		subject, herr, ok := ad.auth.StepUpSubject(req.TempToken, auth.HTTPErrTempTokenRequired, auth.HTTPErrInvalidTempToken)
		if !ok {
			auth.WriteHTTPError(c.Response(), herr)
			return nil
		}
		userID, tenantID = subject.UserID, subject.TenantID
	case strings.TrimSpace(req.Email) != "":
		// An unknown address answers 200; an unknown userId 404s below. Only the
		// address is treated as enumerable, which is the reference's asymmetry.
		user, err := ad.auth.FindUser(c.Request().Context(), "", req.Email, tenantID)
		if err != nil {
			auth.WriteSuccess(c.Response(), http.StatusOK, nil)
			return nil
		}
		userID = user.ID
	case userID == "":
		auth.WriteHTTPError(c.Response(), auth.HTTPErrUserIDOrEmailRequired)
		return nil
	}

	user, err := ad.auth.FindUser(c.Request().Context(), userID, "", tenantID)
	if err != nil {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrUserNotFound)
		return nil
	}
	if user.PhoneNumber == "" {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrPhoneNotSet)
		return nil
	}
	if _, err := ad.auth.SendSMSCode(c.Request().Context(), auth.SMSCodeSendInput{UserID: user.ID, TenantID: user.TenantID}); err != nil {
		auth.WriteServiceError(c.Response(), err)
		return nil
	}
	auth.WriteSuccess(c.Response(), http.StatusOK, nil)
	return nil
}

func (ad *Adapter) smsVerify(c echo.Context) error {
	var req struct {
		UserID    string `json:"userId"`
		Code      string `json:"code"`
		Mode      string `json:"mode"`
		TempToken string `json:"tempToken"`
		TenantID  string `json:"tenantId"`
	}
	if !auth.DecodeOptionalJSON(c.Response(), c.Request(), &req) {
		return nil
	}
	userID, tenantID := strings.TrimSpace(req.UserID), req.TenantID
	var stepUp *auth.TempTokenSubject
	if auth.TwoFactorMode(req.Mode) {
		subject, herr, ok := ad.auth.StepUpSubject(req.TempToken, auth.HTTPErrTempTokenRequired, auth.HTTPErrInvalidTempToken)
		if !ok {
			auth.WriteHTTPError(c.Response(), herr)
			return nil
		}
		stepUp = &subject
	} else if userID == "" {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrUserIDRequired)
		return nil
	}
	var tokens auth.AuthTokens
	var err error
	if stepUp != nil {
		_, tokens, err = ad.auth.CompleteSMSChallenge(c.Request().Context(), *stepUp, req.Code)
	} else {
		_, tokens, err = ad.auth.VerifySMSCode(c.Request().Context(), auth.SMSCodeVerifyInput{UserID: userID, TenantID: tenantID, Code: req.Code})
	}
	if err != nil {
		auth.WriteHTTPError(c.Response(), auth.SMSVerifyHTTPError(err))
		return nil
	}
	ad.cfg.WriteTokens(c.Response(), c.Request(), http.StatusOK, tokens, nil)
	return nil
}

// enrolmentCaller is who an enrolment request acts for: the user Middleware
// put in the context, when the routes sit behind it (Config.EnrolOnLogin
// off), and otherwise whoever auth.Auth.TOTPEnrolmentCaller resolves from the
// request — an access token, or under Config.EnrolOnLogin the enrolment token
// of a 2FA_SETUP_REQUIRED answer.
func (ad *Adapter) enrolmentCaller(c echo.Context, tempToken string) (auth.TOTPEnrolmentCaller, auth.HTTPError, bool) {
	// Only Middleware puts a user there, and the routes sit behind it only
	// with Config.EnrolOnLogin off; with it on, the request's own credential
	// decides.
	if !ad.auth.EnrolOnLogin() {
		if user, ok := UserFromContext(c); ok {
			return auth.TOTPEnrolmentCaller{User: user}, auth.HTTPError{}, true
		}
	}
	return ad.auth.TOTPEnrolmentCaller(c.Request().Context(), c.Request(), tempToken)
}

// twoFactorSetup serves a voluntary enrolment, and under Config.EnrolOnLogin
// a forced one, whose secret is the one the server minted for the enrolment
// token (enrolmentCaller says which).
func (ad *Adapter) twoFactorSetup(c echo.Context) error {
	// The reference reads no body here, so one that is not JSON simply carries
	// no enrolment token.
	var req auth.TOTPEnrolmentRequest
	_ = auth.DecodeOptionalJSONBody(c.Request(), &req)
	caller, herr, ok := ad.enrolmentCaller(c, req.TempToken)
	if !ok {
		auth.WriteHTTPError(c.Response(), herr)
		return nil
	}
	if caller.Forced {
		setup, err := ad.auth.NewForcedTOTPEnrolment(c.Request().Context(), caller.EnrolmentToken)
		if err != nil {
			auth.WriteHTTPError(c.Response(), auth.TOTPEnrolmentHTTPError(err))
			return nil
		}
		auth.WriteJSON(c.Response(), http.StatusOK, setup)
		return nil
	}
	// A voluntary enrolment replaces the account's second factor when it has
	// one, so it asks for a recent one first (auth.Auth.SecondFactorChangeRefusal).
	if herr, refused := ad.auth.SecondFactorChangeRefusal(c.Request(), caller.User); refused {
		auth.WriteHTTPError(c.Response(), herr)
		return nil
	}
	setup, err := ad.auth.NewTOTPEnrolment(caller.User.Email)
	if err != nil {
		auth.WriteServiceError(c.Response(), err)
		return nil
	}
	// The enrolment material is the whole body: no success envelope.
	auth.WriteJSON(c.Response(), http.StatusOK, setup)
	return nil
}

// twoFactorVerifySetup resolves its caller as twoFactorSetup does. A forced
// enrolment, with the secret /2fa/setup minted for its token, opens the
// session the login could not; a voluntary one answers {"success":true} as it
// always has. The code field is "token" on this route and "totpCode" on
// /2fa/verify.
func (ad *Adapter) twoFactorVerifySetup(c echo.Context) error {
	var req auth.TOTPEnrolmentRequest
	bodyErr := auth.DecodeOptionalJSONBody(c.Request(), &req)
	// The caller first, then the body: the order the middleware and the decoder
	// behind it answered in.
	caller, herr, ok := ad.enrolmentCaller(c, req.TempToken)
	if !ok {
		auth.WriteHTTPError(c.Response(), herr)
		return nil
	}
	if bodyErr != nil {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrInvalidBody)
		return nil
	}
	if caller.Forced {
		_, tokens, err := ad.auth.CompleteTOTPEnrolment(c.Request().Context(), caller.EnrolmentToken, req.Secret, req.Token)
		if err != nil {
			auth.WriteHTTPError(c.Response(), auth.TOTPEnrolmentHTTPError(err))
			return nil
		}
		ad.cfg.WriteTokens(c.Response(), c.Request(), http.StatusOK, tokens, nil)
		return nil
	}
	// A voluntary enrolment replaces the account's second factor when it has
	// one, so it asks for a recent one first (auth.Auth.SecondFactorChangeRefusal).
	if herr, refused := ad.auth.SecondFactorChangeRefusal(c.Request(), caller.User); refused {
		auth.WriteHTTPError(c.Response(), herr)
		return nil
	}
	if err := ad.auth.VerifyTOTPSetup(c.Request().Context(), caller.User.ID, caller.User.TenantID, req.Secret, req.Token); err != nil {
		auth.WriteHTTPError(c.Response(), auth.TOTPSetupHTTPError(err))
		return nil
	}
	auth.WriteSuccess(c.Response(), http.StatusOK, nil)
	return nil
}

func (ad *Adapter) twoFactorVerify(c echo.Context) error {
	var req struct {
		TempToken string `json:"tempToken"`
		TOTPCode  string `json:"totpCode"`
	}
	if !auth.DecodeOptionalJSON(c.Response(), c.Request(), &req) {
		return nil
	}
	// Both arguments are the same envelope: this route has no missing-tempToken
	// branch, and it answers INVALID_ACCESS_TOKEN where its siblings answer
	// INVALID_TEMP_TOKEN.
	subject, herr, ok := ad.auth.StepUpSubject(req.TempToken, auth.HTTPErrInvalidStepUpToken, auth.HTTPErrInvalidStepUpToken)
	if !ok {
		auth.WriteHTTPError(c.Response(), herr)
		return nil
	}
	_, tokens, err := ad.auth.CompleteTOTPChallenge(c.Request().Context(), subject, req.TOTPCode)
	if err != nil {
		auth.WriteHTTPError(c.Response(), auth.TOTPVerifyHTTPError(err))
		return nil
	}
	ad.cfg.WriteTokens(c.Response(), c.Request(), http.StatusOK, tokens, nil)
	return nil
}

// twoFactorStepUp is POST <prefix>/2fa/step-up, behind Middleware. See
// auth.Auth.ServeStepUp.
func (ad *Adapter) twoFactorStepUp(c echo.Context) error {
	var req auth.StepUpRequest
	if !auth.DecodeOptionalJSON(c.Response(), c.Request(), &req) {
		return nil
	}
	ad.auth.ServeStepUp(ad.cfg, c.Response(), c.Request(), req)
	return nil
}

// twoFactorStepUpMethods is GET <prefix>/2fa/step-up/methods, behind
// Middleware. See auth.Auth.ServeStepUpMethods.
func (ad *Adapter) twoFactorStepUpMethods(c echo.Context) error {
	ad.auth.ServeStepUpMethods(c.Response(), c.Request())
	return nil
}

func (ad *Adapter) twoFactorDisable(c echo.Context) error {
	user, ok := UserFromContext(c)
	if !ok {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrNoAccessToken)
		return nil
	}
	// Re-read the user rather than trust the access token: a require2FA flag set
	// after the token was issued still has to be honoured. Fails closed; see
	// auth.Auth.TwoFactorDisableUserRefusal.
	if herr, refused := ad.auth.TwoFactorDisableUserRefusal(c.Request().Context(), user.ID, user.TenantID); refused {
		auth.WriteHTTPError(c.Response(), herr)
		return nil
	}
	// The system-wide term is second, as in the reference (per-user at :884-888,
	// settings at :890-896). A settings store that cannot answer fails closed
	// with the reference generic 500 (handleError, :899-901 and :189-195);
	// TwoFactorPolicy logs the error through Config.Logger, because this body
	// carries none of it.
	required, err := ad.auth.TwoFactorPolicy(c.Request().Context())
	if err != nil {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrInternal)
		return nil
	}
	if required {
		auth.WriteHTTPError(c.Response(), auth.HTTPErrTwoFactorRequiredByPolicy)
		return nil
	}
	// Last, before the write: removing the factor asks for a recent one.
	if herr, refused := ad.auth.SecondFactorChangeRefusal(c.Request(), user); refused {
		auth.WriteHTTPError(c.Response(), herr)
		return nil
	}
	if err := ad.auth.DisableTOTP(c.Request().Context(), user.ID, user.TenantID); err != nil {
		auth.WriteServiceError(c.Response(), err)
		return nil
	}
	auth.WriteSuccess(c.Response(), http.StatusOK, nil)
	return nil
}
