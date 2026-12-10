package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// linkSecondFactorGate applies Config.LinkSecondFactor to a link-verify call.
//
// It answers one of three ways:
//   - ("", nil, nil): the gate does not apply, and the link proceeds as before;
//   - ("", ask, nil): the account has a second contact and no code came, so
//     nothing is written and the token stays valid. With method "sms" the code
//     has been sent to the account's phone;
//   - (amr, nil, nil): the code matched, and the account holder is proven; amr
//     is the RFC 8176 value of the factor (AMROTP or AMRSMS), which the session
//     link-verify opens records after "email".
//
// A wrong code, or a method the account cannot prove, burns the token and
// returns ErrInvalidCode: the token lives far longer than a 6-digit code space
// can stand being guessed against.
//
// The gate applies only on the conflict path (the stash carried a provider
// identity) and only to a verified account whose address is the one the token
// went to. An unverified account is claimed by the link instead (link_claim.go),
// and the contacts on it were set by an unproven party.
func (a *Auth) linkSecondFactorGate(ctx context.Context, key string, meta OAuthPendingMeta, in LinkVerifyInput) (string, *LinkSecondFactor, error) {
	s := a.service
	if !s.cfg.LinkSecondFactor || meta.ProviderAccountID == "" {
		return "", nil, nil
	}
	target, err := s.users.GetUserByID(ctx, meta.UserID, meta.TenantID)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return "", nil, nil
		}
		return "", nil, err
	}
	if !target.IsEmailVerified || normalizeEmail(target.Email) != meta.Email {
		return "", nil, nil
	}
	methods := s.secondContactMethods(target)
	if len(methods) == 0 {
		return "", nil, nil
	}
	method := strings.ToLower(strings.TrimSpace(in.SecondFactorMethod))
	code := strings.TrimSpace(in.SecondFactorCode)
	if code == "" {
		ask := &LinkSecondFactor{Methods: methods}
		if method == TwoFactorMethodSMS && slices.Contains(methods, TwoFactorMethodSMS) {
			if _, err := s.SendSMSCode(ctx, SMSCodeSendInput{UserID: target.ID, TenantID: target.TenantID}); err != nil {
				return "", nil, err
			}
			ask.CodeSent = true
		}
		return "", ask, nil
	}
	proven := ""
	if slices.Contains(methods, method) {
		switch method {
		case TwoFactorMethodTOTP:
			if validateTOTPCode(target.TOTPSecret, code, s.now()) {
				proven = AMROTP
			}
		case TwoFactorMethodSMS:
			if ss, ok := s.users.(SMSStore); ok {
				if _, err := s.consumeSMSCode(ctx, ss, target, code); err == nil {
					proven = AMRSMS
				}
			}
		}
	}
	if proven == "" {
		_ = a.oauth.PendingLinks.Delete(ctx, key)
		return "", nil, ErrInvalidCode
	}
	return proven, nil, nil
}

// secondContactMethods is availableTwoFactorMethods without magic-link: the
// factors that prove something other than the mailbox.
func (s *Service) secondContactMethods(user User) []string {
	all := s.availableTwoFactorMethods(user)
	methods := make([]string, 0, len(all))
	for _, m := range all {
		if m != TwoFactorMethodMagicLink {
			methods = append(methods, m)
		}
	}
	return methods
}
