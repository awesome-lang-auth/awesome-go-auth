# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Registration can refuse a malformed address

#### Added
- `Config.CheckEmailOnRegister` / `WithCheckEmailOnRegister` (off by default):
  `POST <prefix>/register` answers `400 {"error":"Email address is not
  valid","code":"INVALID_INPUT"}` (`ErrInvalidEmail`) for an address that is not
  one plain mailbox at a domain name of two labels or more, before anything is
  read or stored. Off, any non-empty address is accepted, as before. Deviation
  `register-can-check-the-email-address`.

### A password change can end the account's other sessions

#### Added
- `Config.RevokeOtherSessionsOnPasswordChange` /
  `WithRevokeOtherSessionsOnPasswordChange` (off by default): a successful
  `POST <prefix>/change-password` revokes every session of the account but the
  one it was asked from, whose refresh token keeps working. The optional store
  interface `OtherSessionsRevoker` does it in one call; otherwise the service
  lists and revokes one by one. A revocation the store refuses answers the
  generic `500`, the password already changed. Off, every session stays alive,
  as before. Deviation `change-password-can-end-the-other-sessions`.
- `ChangePasswordInput.SessionID`, the session to keep, which the adapters fill
  from the request's access token; `Auth.SessionIDOfAccessToken`.

### The acts that end a session can say so

#### Added
- `Config.SessionRevokedEvents` / `WithSessionRevokedEvents` (off by default):
  `identity.session.revoked` (`EventSessionRevoked`) is raised by a password
  reset under `RevokeSessionsOnPasswordReset`, a password change under
  `RevokeOtherSessionsOnPasswordChange`, `DELETE
  <prefix>/sessions/:handle`, `DELETE <admin>/api/sessions/:handle` and
  `Service.RevokeSessionByID`, a spent step-up budget, the claim of an
  unverified account, a replayed authorization code and a replayed refresh token
  (on a store that ends the session for it). One event per act: the user id,
  `data.reason` (the `SessionRevokedBy` values) and `data.sessionIds`, at most
  100 an event. A verifier that does not read the sessions can then refuse the
  access tokens of an ended one before they expire. The announcement never
  fails the act. Off, they are silent, as before. Deviation
  `session-revoked-events-are-an-option`.

#### Fixed
- `POST <prefix>/logout` made with an access token alone revoked the session and
  raised nothing. It raises `identity.auth.logout`, with the user and the
  session, as the logout made with the refresh token does and as the development
  line does for either.

### The admin deletion can publish the account deletion's event

#### Added
- `AdminOptions.DeleteUserEmitsEvent` (off by default): `DELETE
  <admin>/api/users/:id` publishes `identity.user.deleted` (`EventUserDeleted`)
  once the row is deleted, exactly as `DELETE <prefix>/account` does — the user
  id and nothing else, on `Config.Events` — so an outgoing-webhook
  subscription receives the same envelope (same `version`) from either route.
  Published after the provider grants when `DeleteUserRevokesProviderGrants`
  is also set; a deletion that fails publishes nothing; the provenance is the
  admin request's. Off, the route publishes nothing, as before. Deviation
  `admin-user-deletion-emits-user-deleted`.

### Sign in with Apple, and the provider grant revoked on account deletion

#### Added
- `AppleProvider(clientID, redirectURL, secret)`: Apple's issuer
  (`https://appleid.apple.com`), keys (`/auth/keys`), token endpoint
  (`/auth/token`) and revocation endpoint (`/auth/revoke`). Native sign-in is
  on once `NativeAudiences` names the app's bundle id (and the Services ID when
  the web uses Sign in with Apple JS in popup mode). The preset has no
  `AuthURL`: Apple answers a browser authorization that asks for name or email
  with `response_mode=form_post`, which needs a POST callback this port does
  not serve yet, so `GET /oauth/apple` answers the 404 "not configured" stub.
- `AppleClientSecret` / `NewAppleClientSecret(teamID, keyID, p8PEM)`: mints
  the ES256 client secret per request (`kid` the key id; `iss` the team id,
  `aud` `https://appleid.apple.com`, `sub` the client id; default lifetime
  5 minutes, at most `AppleClientSecretMaxTTL` = 15777000 s). Standard library
  only; the key must be a PKCS #8 P-256 PEM, and no error echoes it.
- `OAuthProvider.ClientSecretFunc` (a per-client minted secret, used by the
  redirect flow's token exchange as well) and `OAuthProvider.RevokeURL`.
- Native route, optional body fields: `authorizationCode` — for a provider
  with a `RevokeURL` it is exchanged under the client the id token was issued
  to (`redirect_uri` sent only for the provider's own `ClientID`), the answer's
  id token must verify and name the same subject, and the refresh token is kept
  on the link (`OAuthLinkedAccount.RevocationToken`, `RevocationClientID`;
  never projected by `GET /linked-accounts`). A failed exchange does not fail
  the sign-in (`OAuthNativeResult.RevocationTokenStored` reports it) and is
  handed to the new `OAuthWiring.OnCodeExchangeError`
  (`OAuthCodeExchangeFailure`, no code or token in it), so a wrong team id,
  key id or key is visible at the first sign-in.
  `givenName` / `familyName` — trimmed, control and format characters dropped,
  at most 100 runes — name an account the sign-in creates (before the
  provisioning `FieldMap`) and nothing else.
- `OAuthUserInfo.IsPrivateEmail` (Apple's `is_private_email`, a boolean or its
  string, or a `privaterelay.appleid.com` address in an Apple token without the
  claim), `OAuthUserInfo.GivenName`, `FamilyName`.
- `OAuthService.RevokeToken(ctx, provider, clientID, token)`.
- `OAuthWiring.OnRevokeError` and `OAuthRevokeFailure`; `ErrNoRevocationToken`,
  the failure reported for a link of a provider with a `RevokeURL` that never
  kept a token.
- `AdminOptions.DeleteUserRevokesProviderGrants` (off by default): `DELETE
  <admin>/api/users/:id` reads the user's provider links before deleting the
  row and then deals with them as `Auth.DeleteAccount` does — every link
  deleted, each kept grant revoked once, failures to `OnRevokeError`. For a
  deployment whose erasure runs on the admin route through `MachineAccess`
  because the user's own `DELETE <prefix>/account` is closed. Nothing else of
  the account deletion's cascade comes with it. Off, the route is the
  reference's: one row.
- `ErrLinkNotDeleted`: the `OnRevokeError` failure (wrapping the store's
  error) for a link a deletion could not delete.
- Deviation `sign-in-with-apple-and-revocation-on-deletion`; OpenAPI
  `oauthNative` documents the three optional fields.

#### Changed
- `Auth.DeleteAccount` (`DELETE <prefix>/account`), with OAuth wired: after
  `Service.DeleteAccount` succeeds, each link that kept a refresh token for a
  provider with a `RevokeURL` is revoked once (`token_type_hint=refresh_token`)
  and every link of the account is deleted. Before, the links stayed behind and
  a later sign-in with the same provider account resolved to a user that no
  longer existed (401). Each link is deleted before its grant is revoked, so
  the token is not left at rest however the revocation goes. A failed
  revocation, a link of such a provider without a kept token, a link that
  cannot be deleted, or links that cannot be listed, goes to `OnRevokeError`;
  the deletion stands. The admin user deletion is unchanged unless
  `AdminOptions.DeleteUserRevokesProviderGrants` is set.
- A link written again for a provider account already bound — an explicit
  link (`HandleCallback` with a user to link to) or `POST <prefix>/link-verify`
  — carries over the refresh token the replaced link kept, instead of
  dropping it and leaving the grant unrevocable.

### Native sign-in with a provider id token

#### Added
- `POST <prefix>/oauth/{provider}/native` on all four adapters: a native app
  posts `{"idToken","nonce"}` — the provider's OpenID Connect id token from the
  platform's own sign-in SDK, and the raw nonce whose SHA-256 (lowercase hex)
  it gave the provider — and gets `POST /login`'s answer: the session (cookies,
  or the bearer pair under `X-Auth-Strategy: bearer`, `amr ["oauth"]`) or the
  second-factor challenge. The token is verified against the provider's JWKS
  (RS256 only, `kid` required, an unknown `kid` refetches once under the
  existing rate limit), `iss` in `OAuthProvider.NativeIssuers`, `aud` naming one
  of `OAuthProvider.NativeAudiences` (with several audiences, `azp` too), `exp`
  present and in the future, `iat` not in the future, `sub` present, and the
  nonce; it is accepted once, its hash kept in the `PendingLinkStore` until its
  `exp`. The account is resolved by the callback's own resolution under
  `OAuthWiring.Provisioning`: under the default `conflict` policy an address
  another account holds is `409 {"error","code":"OAUTH_ACCOUNT_CONFLICT","provider","email"}`,
  nothing is linked, and the conflict is stashed for `/link-request` exactly as
  the callback stashes it. New codes: `400 ID_TOKEN_REQUIRED`,
  `400 NONCE_REQUIRED`, `401 OAUTH_ID_TOKEN_INVALID`, `401 OAUTH_NONCE_MISMATCH`,
  `401 OAUTH_ID_TOKEN_REPLAYED`, `503 OAUTH_PROVIDER_UNAVAILABLE`. A provider
  without `NativeAudiences` answers the existing 404 "not configured" stub;
  without both linking stores the route answers `501`. Deviation
  `oauth-native-id-token-sign-in`; OpenAPI operation `oauthNative`.
- `OAuthProvider.NativeAudiences`, `NativeIssuers` and `NativeJWKSURL`, and
  `GoogleProvider` fills the last two with Google's published values. Native
  terms that name audiences but no keys URL or no issuer fail
  `NewOAuthServiceWithConfig` (and are recorded against the provider by
  `NewOAuthService`, where they leave the redirect flow untouched).
- `Auth.OAuthNative`, `OAuthNativeInput`, `OAuthNativeResult`,
  `WriteOAuthNativeConflict`, `NativeIDTokenRoute`.
- `ErrPendingLinkNotFound` and `ErrPendingLinkExpired`, returned by
  `MemoryPendingLinks` (same messages as before). A `PendingLinkStore` used
  with the native route must report a missing or expired key with them (or an
  error wrapping them): the route takes only those as "not spent" and fails
  any other read error closed with `500`. The redirect flow is unchanged and
  still treats every `Get` error alike.
- The spent-token record is keyed on the hash of the token's signing input
  (`header.payload`), not of the whole string: base64url decoding ignores the
  unused low bits of the signature's last character and skips CR/LF, so one
  signature has several spellings that all verify, and each would otherwise
  count as a fresh token.

#### Known limits
- The single-use record is a read then a write on the `PendingLinkStore`, which
  has no conditional write: two presentations of the same token racing inside
  one round trip can both pass. The nonce binding still holds for both. This
  is the only window: re-spelling the signature does not open another, and a
  read that fails is a `500`, not a pass.
- The token is spent before the account is resolved, so after a `409`
  conflict (or a refusal by the provisioning policy) the app asks the provider
  for a fresh id token once the link is confirmed.
- The route is not CSRF-exempt. Native clients send no cookies and are not
  checked; a browser request that carries an access-token cookie needs the
  CSRF pair, as any cookie-authenticated unsafe request does.
- No Apple preset yet; `email_verified` is read as a boolean or as the strings
  `"true"`/`"false"` Apple's tokens use.

### Changing a second factor asks for a recent one

Closes the known limit of the session step-up below: an access token alone
could replace the account's authenticator (`/2fa/setup` + `/2fa/verify-setup`),
remove it (`/2fa/disable`) or change the phone number SMS codes go to
(`/add-phone`). Whoever stole one could lock the owner out and, with the
password, sign in with a factor of their own; the step-up binding only kept
that factor from stepping the stolen session up.

#### Changed
- **BREAKING (behaviour, on by default):** on an account that already has a
  second factor — an enrolled TOTP, or a phone number with SMS configured —
  `POST <prefix>/2fa/setup` and `POST <prefix>/2fa/verify-setup` with an access
  token, `POST <prefix>/2fa/disable` and `POST <prefix>/add-phone` act only for
  a session that presented one of the account's **current** factors within
  `Config.SecondFactorChangeMaxAge` (10 minutes): its `mfa_at` is that recent
  and a factor it presented after its first is one it is bound to and the
  account still holds, so the proof comes from the existing factor and never
  from the one being enrolled. Otherwise they write nothing and answer
  `403 {"error":"A recent second factor is required: step up and retry","code":"STEP_UP_REQUIRED"}`
  when `POST <prefix>/2fa/step-up` would accept one of the session's factors
  (step up, then retry with the access token it answers), or
  `403 REAUTHENTICATION_REQUIRED` when it would not (a session opened before
  the factor was set or after it was replaced, an SMS login, a session-less or
  foreign token, a session store without `SessionAuthenticationStore`). A
  session store with no lookup by id answers `501` there. Unchanged: a first
  enrolment (an account with no second factor), the forced enrolment of
  `Config.EnrolOnLogin`, a user the store does not have, the admin console's
  factor reset, and the `Service` methods, which take no session. All four
  adapters. Deviation `changing-a-second-factor-asks-for-a-recent-one`.

#### Added
- **`Config.AllowSecondFactorChangeWithoutStepUp`** /
  **`WithSecondFactorChangeWithoutStepUp(bool)`**: the opt-out. `true` restores
  the previous behaviour and **weakens security**; keep it for a client that
  cannot step up yet, for as short a time as possible.
- **`Config.SecondFactorChangeMaxAge`** / **`WithSecondFactorChangeMaxAge`**:
  the window, `DefaultSecondFactorChangeMaxAge` (10 minutes) when zero, and
  `MinSecondFactorChangeMaxAge`..`MaxSecondFactorChangeMaxAge` (1 minute to
  1 hour) when set; `New` refuses anything else.
- `Service`/`Auth` **`CheckSecondFactorChange`**,
  **`Auth.SecondFactorChangeRefusal`** (the gate the adapters call, for a host
  that mounts its own handlers), `SecondFactorChangeHTTPError`,
  **`ErrStepUpRequired`**, **`HTTPErrStepUpRequired`**, **`CodeStepUpRequired`**.
  OpenAPI documents the two `403`s on the four routes.

#### Migration
A client that offers "replace authenticator", "disable 2FA" or "change phone"
on an account with a factor handles `403 STEP_UP_REQUIRED` with
`GET <prefix>/2fa/step-up/methods`, `POST <prefix>/2fa/step-up`, and a retry;
`403 REAUTHENTICATION_REQUIRED` with a sign-in. A deployment that cannot ship
that yet sets `WithSecondFactorChangeWithoutStepUp(true)`.

### Session step-up: a fresh second factor without a new login (`mfa_at`, `POST /2fa/step-up`)

A sensitive action can now ask for a second factor presented a moment ago on
the session already open: the user re-proves TOTP or SMS, whichever is active
on the account and picked, and the session's `mfa_at` moves to now. Ports what
#103 had and `amr`/`auth_time` (U8) left out — `mfa_at`, the route, the store
seam, the factor binding and the attempt budget — and adds SMS.

#### Added
- **`mfa_at` on every access token** of a session that presented a second
  factor: at the login (a second factor completing the challenge) and at the
  step-up since; a refresh and the IdP `refresh_token` grant carry it
  unchanged. **`Session.MFAAt`**, **`User.MFAAt`** (filled by `VerifyAccess`,
  the middleware and `UserFromRS256Claims`), **`ClaimMFAAt`**.
- **`POST <prefix>/2fa/step-up`** (all four adapters, behind the access
  middleware): `{"method":"totp","code"}` or `{"totpCode"}` verifies a TOTP
  code; `{"method":"sms"}` texts a code to the session's bound phone and
  answers `{"success":true,"codeSent":true}`; `{"method":"sms","code"}`
  verifies it. That code is stored under a hash scoped to the session, so a
  code `/sms/send` texted never steps up and a step-up code never opens a
  session on `/sms/verify`. A verification moves `mfa_at` to now, adds the factor to `amr`
  and answers a fresh access token alone (`HTTPConfig.WriteAccessToken`: the
  access cookie, or `accessToken` under bearer); the refresh token is not
  rotated. **`GET <prefix>/2fa/step-up/methods`** answers
  `{"success":true,"available2faMethods":[…]}`, the factors the session can
  use, for a chooser.
- **Factor binding.** A session records `Session.TOTPBinding` and
  `Session.PhoneBinding`, fingerprints keyed with `Config.Secret` of the TOTP
  secret and phone number the account held when it opened. The step-up accepts
  those alone, and never the session's own first factor: a factor enrolled,
  replaced or set since answers `403 REAUTHENTICATION_REQUIRED` before any
  code is checked or SMS sent, so a stolen access token cannot enrol its own
  authenticator (or set its own number through `/add-phone`) and step up.
  `IssueTokensForUser` and the IdP code exchange record no binding.
- **Attempt budget.** Every step-up code is counted per session before it is
  checked (TOTP and SMS together); an accepted code resets the count, and the
  wrong code that reaches **`StepUpFailureLimit`** (5) revokes the session. SMS
  sends do not count; `HTTPConfig.RateLimiter` throttles them.
- **`SessionAuthenticationStore`** (`RecordSecondFactor`,
  `RecordStepUpAttempt`), an optional session-store extension the step-up
  writes through — never `UpdateSession` of a row read earlier — so a
  concurrent refresh or logout is never undone; without it both routes answer
  `501`. `MemorySessionStore` implements it.
- `Service`/`Auth` **`StepUp`**, **`SendStepUpSMS`**, **`StepUpMethods`**,
  `Auth.ServeStepUp`, `Auth.ServeStepUpMethods`, `StepUpHTTPError`,
  `StepUpRequest`, `StepUpRoute`, `StepUpMethodsRoute`,
  `ErrReauthenticationRequired`, `HTTPErrReauthenticationRequired`,
  `HTTPErrStepUpMethodInvalid`, `HTTPErrStepUpCodeRequired` and their codes,
  `Session.StepUpAttempts`; `(*nethttp.Adapter).TwoFactorStepUp` and
  `TwoFactorStepUpMethods`. OpenAPI documents both routes. Deviation
  `session-step-up-and-mfa-at`.

#### Changed
- **BREAKING (configuration):** `mfa_at` joins the reserved claim names, and
  every reserved name (`sid`, `tid`, `jti`, `typ`, `iss`, `iat`, `exp`, `amr`,
  `auth_time`, `mfa_at`) is now matched as `encoding/json` matches a field,
  case-insensitively: a claims hook's `Exp` or `MFA_AT` is discarded at mint
  and `UserFieldClaims` refuses it, because a struct decoder reads it as the
  reserved claim. The IdP's RS256 pair drops a hook's `amr`, `auth_time` and
  `mfa_at` in any spelling.
- `HTTPConfig.ResourceServer` unmounts the two step-up routes too:
  `ResourceServerGatedRoutes` lists twenty-one.
- `MemorySessionStore.UpdateSession` keeps the stored `AuthMethods`, `MFAAt`
  and `StepUpAttempts`, so a refresh's write-back cannot undo a step-up that
  landed between its read and its write.

#### Store note
A `SessionStore` that wants the step-up implements
`SessionAuthenticationStore` and persists `MFAAt`, `TOTPBinding`,
`PhoneBinding` and `StepUpAttempts` with the row. One that drops the bindings
fails closed (`403 REAUTHENTICATION_REQUIRED`); one that drops `MFAAt` loses
`mfa_at` at the first refresh.

#### Known limits
- The binding is per session: `/2fa/setup`, `/add-phone` and the SMS login
  accept what they did, so whoever holds a stolen token and completes a fresh
  sign-in gets a session bound to the factor they set. A policy relying on
  `mfa_at` should refuse those routes to sessions without a recent second
  factor. There is no verified-phone flag: the bound number is the one on the
  account when the session opened. *(Closed for an account that already has a
  second factor by "Changing a second factor asks for a recent one" above.)*

### Email verification mode reachable through Options

A host composed from Options (`New`) could not set
`Config.EmailVerificationMode`, so it always ran `none`: a self-registered
address counted as verified at once. And under `strict` nothing handed a new
account its first link, because `/send-verification-email` is authenticated.

#### Added
- **`WithEmailVerificationMode(mode)`** sets `Config.EmailVerificationMode`
  (`none`, `lazy`, `strict`); an unknown mode is refused by `New`. The default
  stays `none`, so nothing changes for a deployment that does not set it.
- **`Config.SendVerificationOnRegister` and
  `WithSendVerificationOnRegister(bool)`**, off by default: a registration that
  leaves the address unverified (`lazy`, `strict`) also mails the verification
  link through the `SendEmailVerification` sender, with the request's link base
  and `emailLang`. A failed send is logged and does not fail the registration.
  Registered as deviation `register-sends-verification-email`.
- **`RegisterInput.LinkBase` and `RegisterInput.Lang`**, filled by the nethttp,
  chi, gin and echo adapters from the request (`emailLang` in the register
  body, documented in the OpenAPI `RegisterInput` schema).

### U8: authentication context on access tokens (`amr`, `auth_time`)

Every access token now says how its session was authenticated (RFC 8176
`amr`) and when (OIDC `auth_time`), so a resource server can require a second
factor, and a recent one, for a sensitive action from the token alone. The
session step-up above adds `mfa_at` and the route that refreshes it.

#### Added
- **`Session.AuthMethods`**, recorded by every path that opens a session:
  `["pwd"]` (password login, registration, accepted invitation), `["pwd","otp"]`
  / `["pwd","sms"]` / `["pwd","email"]` (the login challenge completed by
  `/2fa/verify`, `/sms/verify` or `/magic-link/verify` in mode 2fa, and the
  forced TOTP enrolment), `["email"]` / `["sms"]` (magic-link or SMS login),
  `["oauth"]` (OAuth callback; `["oauth","otp"]` through its challenge),
  `["email"]` for `link-verify` with `loginAfterLinking` and `["email","otp"]` or
  `["email","sms"]` after the account's second contact (`LinkSecondFactor`), and
  nothing for `IssueTokensForUser` and the IdP code exchange.
- **`amr` and `auth_time` on every access token**, from the session row:
  `POST /refresh` and the IdP `refresh_token` grant carry both unchanged. The
  refresh token, step-up token and enrolment token carry no `auth_time`; the
  last two carry the challenge's first factor as `amr`.
- **`User.AuthMethods`, `User.AuthTime`, `User.HasAuthMethod`,
  `User.HasSecondFactor`**, filled by `Auth.VerifyAccess`, the adapters'
  middleware and `UserFromRS256Claims` (also for a remote issuer's OIDC claims).
- **`Auth.CompleteTOTPChallenge(ctx, TempTokenSubject, code)`**, what
  `POST /2fa/verify` now calls; **`TempTokenSubject.AuthMethods`**;
  **`Auth.CompleteSMSChallenge(ctx, TempTokenSubject, code)`** and
  **`Auth.CompleteMagicLinkChallenge(ctx, TempTokenSubject, token)`**, what
  `POST /sms/verify` and `POST /magic-link/verify` call in mode `2fa`. The first
  factor ahead of the second comes only from a verified step-up token's
  subject; `VerifySMSCode` and `VerifyMagicLinkForUser` take none and prove the
  code or link alone (`["sms"]`, `["email"]`).
- Constants `AMRPassword`, `AMROTP`, `AMRSMS`, `AMREmail`, `AMROAuth`,
  `ClaimAMR`, `ClaimAuthTime`. Deviation
  `access-token-carries-amr-and-auth-time`.

#### Changed
- `amr` and `auth_time` join the reserved claim names: a `BuildTokenClaims`
  hook can no longer set them, in any letter case, and `UserFieldClaims`
  refuses them.
- `Service.VerifyTOTP` and a step-up token from the public `IssueTempToken`
  know no first factor: the session they open records `["otp"]` alone.
- **Go API:** `auth.Session` and `auth.TempTokenSubject` now hold a slice and are
  no longer comparable with `==`.

#### Store note
A `SessionStore` must persist `Session.AuthMethods` with the row. One that
does not drops it at the first refresh, which fails closed (no `amr`).

#### Known limits (unchanged by this release)
- The voluntary `/2fa/setup`, `/2fa/verify-setup` and `/2fa/disable` and
  `/change-email/request` accept a bare access token, as in the reference: a
  stolen access token can replace the factor or the address, and a later
  sign-in then honestly reports `["pwd","otp"]` with the new factor. A policy
  that relies on `amr` should also refuse those routes to sessions without a
  recent second factor (or block them at the edge).

Account linking hardening: a delivery-webhook kind for the account-link mail,
the claim of an unverified account when a provider identity is linked to it,
and the second factor after the OAuth callback and after `link-verify`.

Two changes act on upgrade, with no configuration change: an OAuth callback or
a `link-verify` with `loginAfterLinking` for an account that needs a second
factor no longer issues a session (it answers the challenge), and linking on a
proof of the address to an account whose address was unverified removes that
account's password, authenticator, pending change of address and sessions. The
API changes are additions only.

### Added
- **`DeliveryKindAccountLink` (`"account-link"`) and
  `DeliveryWebhook.SendAccountLink`.** The `POST <prefix>/link-request` mail had
  no webhook kind, so a deployment whose mail leaves through the delivery
  webhook answered the account-conflict flow with success and sent nothing.
  `SendAccountLink` has `OAuthWiring.DeliverLinkToken`'s signature and posts an
  `AccountLinkDelivery` (`userId`, `tenantId`, `email`, `provider`, `token`,
  `expiresAt`, `linkBase`, `lang`); the ready-made `/link-verify` URL is not on
  the wire. `LinkTokenDelivery` gains `UserID`, `TenantID`, `ExpiresAt` and
  `LinkBase`, filled by `LinkRequest`.
- **`OAuthCompleteResult.Challenge`, `LinkVerifyResult.Challenge` and
  `HTTPConfig.TwoFactorLink`.**
- **`Config.LinkSecondFactor` / `WithLinkSecondFactor` (off by default).** On
  the account-conflict path of `POST <prefix>/link-verify`, a verified account
  with a second contact (enrolled TOTP, or a phone number with SMS configured)
  proves it before the provider identity is linked: `403
  LINK_SECOND_FACTOR_REQUIRED` with `available2faMethods` and `codeSent`, the
  SMS sent on `{"method":"sms"}`, the link written (and the session opened
  under `loginAfterLinking`) on `{"method","code"}`; a wrong code answers `401
  LINK_SECOND_FACTOR_INVALID` and burns the token. Magic-link is never offered,
  an account without a second contact links as before, and an unverified one is
  claimed instead. New: `LinkVerifyInput.SecondFactorMethod` /
  `SecondFactorCode`, `LinkVerifyResult.SecondFactor`, `LinkSecondFactor`,
  `WriteLinkSecondFactor`, the two codes and `HTTPErrLinkSecondFactorInvalid`.

### Fixed
- **An OAuth login that needs a second factor no longer completes without one**
  (known limitation since 0.2.0). The callback asks what `POST /login` asks —
  enrolled TOTP, per-user `Require2FA`, `Config.Require2FA` — and answers a
  gated account with a `302` to `<siteURL><prefix>/2fa?tempToken=…&methods=…`
  and no session, as the reference's `handleOAuthLogin` does
  (`auth.router.ts:1987`). The redirect always carries the step-up token,
  never the `EnrolOnLogin` enrolment token, which would open a session from a
  URL. `HandleCallbackWithPolicy` called directly is unchanged.
- **`link-verify` with `loginAfterLinking` asks for the second factor.** An
  account that needs one gets `POST /login`'s challenge body and no session; the
  emailed token proves only the mailbox. The reference shares the gap.
- **Linking an unverified account claims it** (pre-registration takeover). When
  `link-verify` links on the conflict path, or the callback links under
  `OnEmailMatch: "link"` with a provider-asserted address, to an account whose
  address was never verified, the account's password, reset token,
  authenticator, pending change of address and sessions are removed first and
  the address is marked verified; a claim that cannot be completed links nothing
  and keeps the token valid. The reference shares the gap.

## [0.16.0] - 2026-11-24

Password reset and login hardening (#109, #110, #111, #112): a reset mail is
sent before its token is stored, so a refused delivery no longer kills the link
mailed before it; the public credential routes refuse a body over 16 KiB;
`Config.EmailLangs` bounds the language a request selects; `/forgot-password`
can answer in the same time for every address; a refused password login costs
one bcrypt comparison whatever the address names; a reset can end the account's
sessions; and the enrolment token gets a lifetime of its own.

Four changes act on upgrade, with no configuration change: `/forgot-password`
sends before it stores (a sender that spends the token from inside the call now
gets `ErrInvalidToken`); the ten public credential routes answer a body over
16 KiB with `413 BODY_TOO_LARGE`; every refused password login runs a bcrypt
comparison, an unknown address's included, so a deployment that limits per
address only should add a per-client limit in front of the login routes; and
`/change-password` ends an outstanding reset link. So do the other entries
under Fixed. The rest is opt-in and off by default: `Config.EmailLangs`,
`Config.ForgotPasswordMinResponseTime`, `Config.RevokeSessionsOnPasswordReset`
(with `UserSessionRevoker` and `AuthCode.Credential`) and
`Config.EnrolmentTokenTTL`. The API changes are additions only; hosts that
implement `UserPasswordStore` or `SessionStore` should read Changed and Fixed.
The `amr`/`auth_time`/`mfa_at` claims (#103) remain held back by their open
security review.

### Added
- **`Config.EmailLangs` (`WithEmailLangs("it", "en")`): the languages a
  request's `emailLang` may select.** The body field reached every sender
  exactly as posted — any string, as long as the request body allowed — so a
  delivery webhook relayed whatever a stranger typed, and a receiver that bounds
  its own input could refuse the delivery for it. With the option set, the
  language of every mail that carries one — `forgot-password`,
  `send-verification-email`, `change-email/request`, `magic-link/send`, the
  `link-request` mail, the invitation, and the email-changed notice for a direct
  caller — reaches the sender as one of the configured entries, matched without
  regard to case and then by its primary language subtag (`IT`, `it-IT` and
  `it_IT` are `it`), or as `""` for anything else: an unlisted language, a value
  that is not a language tag, one longer than 35 characters. `""` is what every
  sender reads as the deployment's default, so no request is refused for its
  language and no answer depends on it. Unset — the default — `emailLang`
  passes through as sent, as before, so a sender rendering more languages than
  the built-in `it` and `en` keeps them. Entries that are not language tags
  make `New` fail. The normalisation happens where each delivery is built, so
  it holds for the four adapters and for a direct caller of the service alike.
- **A password reset can end the account's sessions, behind
  `Config.RevokeSessionsOnPasswordReset` (`WithRevokeSessionsOnPasswordReset(true)`),
  off by default.** Off, `POST <prefix>/reset-password` stays the reference's
  answer: the password changes and every session opened before stays alive,
  so a reset after a leak ended nothing the leak had opened. On, once the new
  password is stored and before the token is cleared, `Service.ResetPassword`
  revokes every session the account holds under its tenant that is neither
  revoked nor expired, through `SessionAdminStore` (`ListSessionsForUser`,
  `RevokeSessionByID`); one the store no longer has is skipped. Refresh tokens
  of those sessions then answer `401 SESSION_REVOKED`, and the OIDC grants that
  end with their session end with them. Access tokens already issued stay valid
  until they expire (`AccessTokenTTL`, 15 minutes by default) under
  `SessionCheckOn` `refresh` or `none`; under `allcalls` they are refused at
  once. The answer is the same `200` and the reset still opens no session.
  **A revocation the store refuses fails the reset** with the generic `500` and
  a `Config.Logger` line naming the user: the password has changed by then, but
  a `200` would tell the person that a session still usable was gone. The others
  are revoked all the same, and the token is left as it is, so on a store that
  keeps it until it is cleared (`MemoryUserStore`) the same link completes the
  revocation; a store that consumes it at lookup needs a new link. The store's
  error is formatted, not wrapped, so no session store can turn the answer into
  `400 Invalid reset token` for a reset that has changed the password.
  `NewService` (and so `New`) refuses the option on a session store that
  implements neither `SessionAdminStore` nor `UserSessionRevoker`. The
  revocation runs without the caller's cancellation, bounded by its deadline,
  so a client that goes away after the password write cannot stop it.
  Registered as the deviation `reset-password-can-revoke-sessions`.
  The option also ends what the old password opens that the revocation cannot
  find:
  - **a password login in flight across the reset.** Every login that opens a
    session on the strength of the password (`Service.Login`,
    `LoginWithChallenge` — `POST <prefix>/login` and the IdP's `/authorize`
    form — the IdP's `/token`, and the forced enrolment of `EnrolOnLogin`)
    reads the account again once its session exists, and if the stored hash
    is no longer the one it proved, gives the session up and is refused: as a
    wrong password at login (`identity.auth.login.failed`, no
    `identity.auth.login.success`), `invalid_grant` at `/token`,
    `ErrInvalidToken` at the enrolment. A session opened before the
    revocation began is revoked by it; one opened after it belongs to a login
    that sees the new password.
  - **an OIDC authorization code minted before the reset**, through
    `AuthCode.Credential` (below): `/token` refuses it with `invalid_grant`.
  - **a console token from `POST <admin>/login`** for a store account, which
    lived 24 hours with no session behind it: under the option it carries a
    `cred` claim, the fingerprint of the password its login proved, and the
    admin guard refuses it once the password is another (`401`, or the login
    form for a browser).

  Not ended by it: a step-up token minted before the reset, which still
  completes its challenge for `TempTokenTTL` (5 minutes by default) for
  whoever holds the second factor; and an access token on the admin console,
  which accepts one without reading its session under every `SessionCheckOn`,
  `allcalls` included, until it expires (`AccessTokenTTL`). Nor a login whose
  own `PasswordVerifier` migration write lands after the reset's: with or
  without the option, that write replaces the new password with the old one,
  and the login keeps its session; the person resets again. An enrolment token
  is bound to the password and stops working. The option rests on
  `GetUserByID` seeing a password write that has returned, on a revocation
  that reaches every session whose creation had returned when it began, and
  on an `AuthCodeStore` that keeps `AuthCode.Credential`. Turning it on
  refuses, once, the authorization codes and store-account console tokens
  minted before it; and a password login is refused if the account's hash
  changes between its comparison and its session, whatever changed it.
- **`UserSessionRevoker`, an optional session-store interface:
  `RevokeSessionsForUser(ctx, userID, tenantID)` revokes every session an
  account holds in one call.** The reset's revocation prefers it to listing
  the account's sessions and revoking them one by one, which is only as
  complete as the listing: a store whose listing refuses past a cap failed
  every reset of an account over it with nothing revoked, and one that lists
  from an eventually consistent index could miss a session opened just before
  the reset. The contract is the effect — every session whose creation had
  returned when the call began is revoked; one created later belongs to a
  login that re-reads the account — so a store may page with no cap or record
  a per-account revocation time, ordered as the sessions' creation was
  (`Session.CreatedAt` comes from the service's clock). `MemorySessionStore`
  does not need it: its listing is complete.
- **`AuthCode.Credential`.** Under `RevokeSessionsOnPasswordReset`,
  `/authorize` stores an HMAC under `Config.Secret` of the password hash its
  login proved, and `/token` refuses a code whose credential is empty or no
  longer the account's. An `AuthCodeStore` that maps fields one by one must
  keep it before the option is turned on; with the option off it is empty and
  never read.
- **`Config.EnrolmentTokenTTL` (`WithEnrolmentTokenTTL(15 * time.Minute)`): a
  lifetime of its own for the enrolment token of a `2FA_SETUP_REQUIRED`
  answer.** Under `Config.EnrolOnLogin` that token — what `/2fa/setup` and
  `/2fa/verify-setup` complete a forced enrolment with, after a login or the
  acceptance of an invitation — lived `Config.TempTokenTTL`, the step-up
  challenge's lifetime, 5 minutes by default, and no option reached it: a
  consumer whose invitees install an authenticator app during enrolment had
  five minutes from the password to the first code, and a longer
  `TempTokenTTL` would have lengthened every step-up challenge with it. Set,
  the new field is the enrolment token's lifetime and no other token's: the
  token's `exp` carries it, so `exp - iat` is the window a client can show;
  every use honours it until `exp` plus `Config.ClockSkew`; and nothing else
  the enrolment depends on lapses sooner, since the secret `/2fa/setup`
  answers is derived from the token and `verify-setup` checks the code when it
  is called. The step-up token keeps `TempTokenTTL`. Zero, the default, keeps
  `TempTokenTTL` for the enrolment token too, so nothing changes for a
  deployment that does not set it; anything else must lie between
  `MinEnrolmentTokenTTL` and `MaxEnrolmentTokenTTL` (new, 1 and 30 minutes),
  or `New` fails. A longer window is longer for whoever holds a copy of the
  token as well: for an account with no factor the token alone completes the
  enrolment and opens a session, so 15 minutes is three times the default's
  exposure. A copy is worth the factor too, and that outlives the token:
  `/2fa/setup` answers the same secret for every call with the same token and
  records nothing, so a copy that calls it before the owner enrols with that
  token learns the secret of the factor the owner then enrols, and keeps it
  after the token has expired; with the password, it answers the step-up until
  the factor is replaced. Treat a leaked enrolment token as a leaked factor:
  change the password, then enrol a new factor in its place. The token's
  binding to the password, and its refusal while the account has a factor,
  are unchanged; that refusal does not spend it, so a factor removed before
  `exp` without a password change brings the token back, with the same
  secret: reset the password together with the factor. The register entry
  `forced-enrolment-opens-a-session` now says how long the token lives and
  what a copy of it is worth.

### Security
- **The public credential routes refuse a body over 16 KiB, before anything
  reads it.** `POST <prefix>/forgot-password`, `/reset-password`,
  `/magic-link/send`, `/magic-link/verify`, `/sms/send`, `/sms/verify`,
  `/change-email/confirm`, `/invitations/accept`, `/link-request` and
  `/link-verify` read whatever body arrived, up to whatever the platform in
  front of them allowed, and a rate limiter that decodes the body to find the
  address it limits read it first. All four adapters now put
  `CredentialRouteBodyLimit` in front of these routes, outermost — ahead of
  `HTTPConfig.RateLimiter` and the CSRF check — and answer a body over
  `CredentialRouteMaxBodyBytes` (16 KiB) with
  `413 {"error":"Request body too large","code":"BODY_TOO_LARGE"}`
  (`HTTPErrBodyTooLarge`, `CodeBodyTooLarge`): a declared `Content-Length` over
  the bound is refused unread, and a body that declares none, or understates
  it, is read to one byte past the bound and refused there. No account has been
  looked up by then, so the answer is the same for every address. A body within
  the bound is passed on byte for byte and answered as before; nothing those
  routes read comes near 16 KiB. The served OpenAPI document lists the `413`
  on the ten routes. New: `CredentialRouteMaxBodyBytes`, `CodeBodyTooLarge`,
  `HTTPErrBodyTooLarge`, `LimitCredentialRouteBody` (the check, for gin, echo or
  a host's own router) and `CredentialRouteBodyLimit` (the net/http
  middleware), which a host that mounts one of these handlers by hand wraps it
  in to keep the bound. Registered as the deviation
  `credential-route-bodies-are-bounded`: the reference leaves the bound to its
  host's `express.json()`, 100 kB by default. The bound limits what the server
  reads, not what a sender relays: a body within it can still carry an
  `emailLang` of several kilobytes, which a delivery webhook forwards
  JSON-encoded and up to six times longer; `Config.EmailLangs` bounds that.
  The ten are the public routes that hand their body to a sender or spend a
  credential a mail or a text delivered: the other public routes (`/register`,
  `/login`, `/refresh`, `/logout`, the `/2fa` routes, the IdP's token endpoint,
  the admin console's `/login`) and the mail routes behind a session or the
  admin guard are not bounded, and a deployment that wants them bounded puts a
  limit in front of the mount.
- **`POST <prefix>/forgot-password` can answer in the same time for every
  address: `Config.ForgotPasswordMinResponseTime`
  (`WithForgotPasswordMinResponseTime(d)`), off by default.** The route already
  answered every address with the same status and body, but a known address
  waited for its mail to be handed to the sender — a synchronous webhook or relay,
  often a second or more — while an unknown address, or one an invitation
  reserves, was answered right after a lookup, so the time alone told accounts
  apart. With a floor set, `Auth.ForgotPassword` holds every answer until the
  floor has passed since the request reached it: a mail sent, an unknown or
  reserved address, a failed send, a failed store (the `500`) alike. A branch
  that already took longer is not held further, so the floor hides the
  difference only when it is above the slow branch's worst case: the lookup,
  the sender's timeout and the token write. The hold ends 100 ms before the
  request context's deadline — on AWS Lambda the function's, where an answer
  written later is a timeout — and the work behind the answer ends then too,
  with or without a floor: a sender still running at that moment is cut off,
  as a failed delivery, so a known address is not answered at the deadline
  itself. The hold does not end when the context is cancelled: on a Go
  `net/http` server a client that half-closes its connection cancels the
  request context and can still read the answer, so a cancelled request is
  held like any other. Keep the floor below every timeout the context does not
  carry (`http.Server.WriteTimeout`, a proxy's, an API gateway's). A body
  refused before the service is reached (`400`, `413`) is not held, and
  neither is `Service.ForgotPassword`. Sending from a goroutine once the
  answer is written is no option for a runtime that freezes at that point; a
  sender that only hands the delivery to a durable queue keeps the slow branch
  short enough for a small floor, though the token is then stored once the
  queue has the delivery rather than once the mail is out. What it costs:
  every request lasts at least the floor, so on a runtime that counts
  concurrent executions the route needs its request rate times the floor in
  concurrency and billed duration, which a limiter keyed on the address does
  not bound; put a per-client limit or reserved capacity in front. What it does
  not hide: the `500` of a failed store, which only a known address reaches,
  and the same time difference on `/magic-link/send` and `/sms/send`. Zero is
  off, as before; a negative value makes `New` fail.
- **A refused password login costs one bcrypt comparison whatever the address
  names.** `POST <prefix>/login` — `Service.Login` and `LoginWithChallenge`,
  so the IdP's login form and the MCP `auth_login` tool too — ran bcrypt only
  for an account with a stored hash: an address no account holds was refused
  right after the lookup, and so was an account without a password (OAuth-only,
  magic-link-only) or with a migration's marker in the hash column, which bcrypt
  refuses before any key derivation. The difference is a whole key derivation,
  tens of milliseconds at the default cost, so the answer's time said which
  addresses have accounts, though its status and body did not. Each of those
  paths now compares the password against a stand-in hash first, written at
  `Config.BcryptCost` (`bcrypt.DefaultCost` when unset) and computed once per
  `Service` on the first refusal that needs it — not at construction, so a cold
  start does not pay for it, and that first refusal pays twice, once.
  `POST <admin>/login` had the same shape, and its doc comment said closing it
  on one route alone would only move the difference: it now runs one
  comparison on every path too, the bootstrap secret's constant-time check
  included. The answers are unchanged — the stand-in comparison's result is
  never read — and so is the API. What stays uneven: a configured
  `PasswordVerifier` adds its own latency to the accounts it is consulted for,
  as before; a hash written before `BcryptCost` was raised compares at its
  own, lower cost; on `POST <admin>/login` the configured root user's hash
  (`AdminRootUser.PasswordHash`) compares at the cost it was generated at,
  while an unknown address costs the stand-in at `Config.BcryptCost`, so
  generate it at `BcryptCost`; and there the root user's address, when a
  store account holds it too, costs a wrong password two comparisons, because
  the store account is still tried after the root as in the reference. What
  it costs: every refused login, an unknown address's included, now runs a
  full key derivation, and a rate limiter keyed on the address in the body
  does not bound that — every new address has a budget of its own — so a
  deployment that limits per address only should add a per-client limit in
  front of the login routes. See README_DETAILED, "Login cost".

### Changed
- **`POST <prefix>/forgot-password`, `/reset-password`, `/magic-link/send`,
  `/magic-link/verify`, `/sms/send`, `/sms/verify`, `/change-email/confirm`,
  `/invitations/accept`, `/link-request` and `/link-verify` answer a body over
  16 KiB with `413 BODY_TOO_LARGE`**, on every adapter and with no option to
  turn it off; see Security. A client sending a larger body to one of them got
  the route's usual answer before.
- **`Service.ForgotPassword` sends before it stores, and finishes what it
  started.** A direct caller sees the token stored only once
  `Config.SendPasswordReset` has returned `nil`, so the token cannot be spent
  from inside the sender; a failed send stores nothing and leaves the earlier
  token in place. And once the address has named an account, the invitation
  check, the send and the store run under the caller's context without its
  cancellation — bounded by its deadline, when it has one — so cancelling the
  context no longer stops a send that has begun. On the route,
  `Auth.ForgotPassword` brings that deadline 100 ms forward, the moment a held
  answer is let go, so that the answer is written before the request's own
  deadline; the library call keeps the caller's. A sender needs a timeout of
  its own (`DeliveryWebhook` has one). See Fixed.
- **`POST <prefix>/change-password` ends an outstanding reset link.** Once the
  new password is stored, `Service.ChangePassword` clears the account's reset
  token (`UserPasswordStore.ClearResetToken`), so a link whose token was
  stored before the change answers `400 {"error":"Invalid reset token"}` on
  `/reset-password` from then on; before, it still set a password until it
  expired. Since a failed delivery no longer replaces the account's link (see
  Fixed), asking again cuts a link off only when the new mail goes out;
  changing the password cuts it off whether or not a mail can be delivered.
  One link outlives the change: a `/forgot-password` request whose mail is
  still with the sender when the password changes stores its token after the
  clear, and that link works like any other. It goes to the account's own
  address, whose holder can ask for a new link after the change anyway;
  closing that window would take a token write conditional on the password,
  which `UserPasswordStore` does not offer. The clear runs without the
  caller's cancellation, and one that fails is logged
  (`auth: the password of user "…" was changed, but its reset token could not
  be cleared, …`) and does not fail the change, which answers as before.
  `ClearResetToken` is now called on every change, whether or not a token is
  outstanding, so a store must treat a clear with nothing to clear as a no-op
  (`MemoryUserStore` does); one that errors there logs that line on every
  change. Registered as the deviation `change-password-ends-the-reset-link`:
  the reference leaves the reset token as it was.

### Fixed
- **`POST <prefix>/forgot-password`: a refused or failed delivery no longer
  kills the link mailed before it.** The route stored the new token — which
  replaces the account's earlier one — and then sent it, so a request whose
  mail was then refused or lost (a relay's daily cap, a gateway that is down)
  left the account with a token nobody had received and the earlier link dead;
  a handful of such requests, well inside any per-address rate limit, kept an
  account out of the reset until a mail got through. `Service.ForgotPassword`
  now sends first and stores the token only once `Config.SendPasswordReset`
  returned `nil` (at once when no sender is configured, as before, so a caller
  delivering the returned token itself is unaffected). A failed send stores
  nothing: the earlier link keeps working until it expires, a delivered one
  replaces it or the password is changed (see Changed), and the route still
  answers `200 {"success":true}` for every address. This works with any
  `UserPasswordStore`, a replace-on-issue one included — the order changes
  nothing in the store contract. What the order costs: a sender that reports a
  failure after the message did leave (a timeout on its answer) leaves that
  message's link unusable, and a store write that fails after a good send
  answers the `500` a store failure always answered, with a mailed link that
  will not work — logged as `auth: a password reset was delivered but its
  token could not be stored, …`, without the address. The
  token becomes valid only once the sender has returned `nil`, so a sender or
  test harness that spends it from inside the call gets `ErrInvalidToken`; and
  only a delivered request replaces a link now, so asking again cuts off a
  link mailed before only when the new mail goes out (changing the password
  cuts it off in any case). The two authenticated routes keep the reference's
  store-then-send order. The `forgot-password-succeeds-on-delivery-failure`
  entry now says so.
- **`POST <prefix>/forgot-password`: a client that goes away mid-request no
  longer changes what the route does.** On a Go `net/http` server a client that
  half-closes its connection cancels the request context while it can still
  read the answer. Hanging up while the sender ran cut a delivery webhook's
  call short — no mail, or a mail whose answer was lost and whose token, under
  the new order, would never be stored — and a store that honours its context
  could fail the write and answer `500`, a status only a known address
  reaches. Once the address has named an account, the invitation check, the
  send and the store now run under the request context without its
  cancellation, bounded by its deadline: the mail goes out and its token is
  stored whether or not the client stays.
- **`POST <prefix>/reset-password`: a client that goes away once the new
  password is written no longer leaves the spent link working.** The reset
  cleared the token under the request context, so a client that half-closed
  its connection right after the password write made a store that honours its
  context skip the clear: the reset answered `500` with the password already
  changed, and the same link set a password again until it expired.
  `Service.ResetPassword` now clears the token without the caller's
  cancellation, bounded by its deadline, as the change-password clear does
  (see Changed). A clear that fails still fails the reset, as before. A store
  that consumes the token when it is looked up was not exposed.
- **`MemorySessionStore`: a refresh in flight no longer undoes a revocation.**
  `Service.Refresh` reads the session, then writes it back rotated; a logout,
  an administrator's revocation or a reset's that landed in between was
  overwritten by the copy the refresh had read, and the session kept
  refreshing. `UpdateSession` now refuses a write that would clear a
  revocation, with `ErrSessionRevoked`, which the refresh answers as
  `401 SESSION_REVOKED`. The `SessionStore.UpdateSession` doc asks the same
  of every store.

## [0.15.0] - 2026-11-21

Staff invitations for invite-only realms (#106): an administrator, or a back
office through `AdminOptions.MachineAccess`, invites an address; the invitee
accepts once with a single-use, hashed-at-rest token, sets a password and, under
`Require2FA`, enrols TOTP before any session opens.

Opt-in: with no `InvitationStore` (`WithInvitationStore`) none of the routes is
mounted and nothing changes. Stores that implement `InvitationStore` must read
users with strong consistency (the acceptance reads the row back after an
ambiguous password write). The `amr`/`auth_time`/`mfa_at` claims (#103) remain
held back by their open security review.

### Added
- **Invitations: how a closed deployment gets its accounts over HTTP**,
  behind `Config.Invitations` (`WithInvitationStore`), off by default. Under
  `HTTPConfig.ClosedRegistration` no route created an account at all — the
  admin API lists, reads, deletes and promotes — so an invite-only deployment
  had to provision people from host code. The reference ships the mail and no
  route around it (`MailerService.sendInvitation` and its `invitation`
  template, `mailer.service.ts:210-227`); the routes are this port's,
  registered as the deviation `invitations-are-an-addition`. With a store
  configured, and only then:
  - **`POST <admin>/api/users/invitations`** `{email, role?, tenantId?,
    metadata?, emailLang?}`, behind the admin guard — `MachineAccess` and the
    session policy decide it as they decide every admin route — creates a
    pending account (no password, no factor, address unverified, `role` on
    `User.Role`, `metadata` through the `UserMetadataStore`) and an invitation:
    a token of 256 random bits of which the store keeps the SHA-256, valid
    `Config.InvitationTTL` (`WithInvitationTTL`, 72 hours by default; zero
    means the default, so a hand-built `Config` stays valid). It answers
    `201 {success, invitationId, userId, email, expiresAt}`. The body must be
    `application/json` (`415` otherwise: the admin router has no CSRF layer, and
    a cross-site form cannot send JSON), and the address one plain mailbox — no
    list, display name, whitespace or control character
    (`ErrInvalidInvitationEmail`, `400`), since accepting marks it verified. The
    token goes to the new `Config.SendInvitation` (`WithInvitationSender`) and
    **never into the answer** — unless the deployment has no sender and
    `AdminOptions.RevealInvitationToken` says the caller delivers it, when the
    answer adds `token` and `acceptUrl`. With neither the route refuses (`501`)
    rather than create an invitation nobody can deliver. An address that has an
    account is `409`; with `Config.InvitationReinvite`
    (`WithInvitationReinvite`) a still-pending one is invited again — `200`, the
    same account as it is, a fresh token, the earlier tokens retired — and a
    re-invitation naming another `role` or `tenantId` is `409`
    (`ErrInvitationMismatch`). A send that fails is `502` and is undone, so the
    call can be repeated; an account the invitee accepted in the meantime (a
    sender that delivered, then failed) is kept. Under the console's
    `AdminFirstUser` policy the route answers `501`: the account an invitation
    creates, the moment it is sent, could become the first user that policy
    names.
  - **`GET <admin>/api/users/invitations`** lists the invitations neither
    accepted nor revoked, `status` `pending` or `expired`, never a token or its
    hash; **`DELETE <admin>/api/users/invitations/{id}`** revokes one (`404`
    unknown, `409` no longer pending) and deletes the account it reserved only
    if nobody has used it — no password, no factor, the address unverified, no
    session, no linked provider; `accountRemoved` says which. An account that
    goes takes the role assignments, tenant memberships and metadata a host
    attached to it. With a store configured the listing path
    shadows `GET <admin>/api/users/{id}` for the id `"invitations"`, which no
    id this package mints can be.
  - **`POST <prefix>/invitations/accept`** `{token, password}` on all four
    adapters: public, CSRF-exempt, behind `HTTPConfig.RateLimiter`, mounted
    under `ClosedRegistration` too and never under `ResourceServer`. A missing
    field (`400 INVALID_INPUT`), or a password shorter than `MinPasswordLen` or
    longer than the 72 bytes bcrypt hashes (`400 WEAK_PASSWORD`), is refused
    before the token is touched. The token is then consumed —
    atomically, once — and every refusal of it is one answer,
    `401 {"error":"Invalid or expired invitation","code":"INVALID_INVITATION"}`:
    unknown, expired, revoked, replayed, or naming an account that is gone,
    already active or whose address moved. On success the password is set, the
    address marked verified, and the answer is what the login would give next:
    under `Config.Require2FA` (or the user's flag) its challenge —
    `403 2FA_SETUP_REQUIRED` whose `tempToken`, under `Config.EnrolOnLogin`, is
    the enrolment token of #102, so the invitee enrols TOTP before any session
    opens — and otherwise the registration's `201 {success, userId}`, with a
    session only when `Config.IssueSessionOnRegister` allows one. A failure of
    the acceptance's own once the token is spent — a store write, a challenge
    that cannot be minted, a client gone away — hands the token back
    (`InvitationStore.ReleaseInvitation`) with the account still pending, so the
    same link can simply be retried. A password write that answers an error is
    read back first, since it may have landed: one that did completes the
    acceptance, and one whose outcome cannot be told leaves the token spent and
    the address verified — so `/forgot-password` reaches the account — and is
    logged with both ids. A session that cannot be opened after the password
    is stored leaves the `201` without one, and the invitee logs in.
  - **Delivery:** `InvitationDelivery`, `InvitationSender`, `InvitationURL`
    (`<base>/invitations/accept?token=…`; no page ships for it),
    `InvitationMailer` (the reference's template, rendered with `{link}` alone,
    `en` and `it`) and `DeliveryWebhook.SendInvitation`
    (`DeliveryKindInvitation`, `"invitation"`).
  - **Events**, outside `EventNames()` as `identity.admin.machine.access` is:
    `identity.user.invited` (`invitationId`, `email`, `invitedBy`,
    `invitedByKind`, `expiresAt`, `accountCreated`),
    `identity.user.invitation.accepted` (`invitationId`) and
    `identity.user.invitation.revoked` (`invitationId`, `revokedBy`,
    `revokedByKind`, `accountRemoved`), with the account's user and tenant and
    the request's provenance. Each invitation records who created it —
    `InvitedBy` is the `MachineAccess` principal or the administrator's user id
    — and a machine call also raises the guard's own audit event. No event, log
    line or error carries a token or its hash.
  - **The store seam:** `InvitationStore` (six methods; its doc comment is the
    implementor's contract, the atomic consume, the release that hands a
    failed acceptance's consume back, and the DynamoDB layout included),
    `MemoryInvitationStore` (one process only; it forgets an accepted or
    revoked record a day after it ended), and the `Invitation` record. New too: `Service.InviteUser`, `AcceptInvitation`,
    `RevokeInvitation`, `ListPendingInvitations`, `InvitationsEnabled` with
    `Auth` delegates; `InviteUserInput`, `InvitationResult`,
    `AcceptInvitationInput`, `InvitationAcceptance`, `InvitationRevocation`,
    `InvitationAcceptRequest`; `InvitationAcceptHTTPError`,
    `HTTPConfig.WriteInvitationAcceptance`, `HTTPErrInvalidInvitation`,
    `HTTPErrInvitationInputRequired`, `CodeInvalidInvitation`;
    `ErrInvalidInvitation`, `ErrInvitationNotFound`, `ErrInvitationNotPending`,
    `ErrInvalidInvitationEmail`, `ErrInvitationMismatch`;
    `InvitationAcceptRoute`, `AdminInvitationsPath`, `DefaultInvitationTTL`,
    `InvitedByMachine`, `InvitedByUser`; `OpenAPIInfo.Invitations` (set by
    `(*nethttp.Adapter).OpenAPIInfo()`); `(*nethttp.Adapter).AcceptInvitation`
    and `InvitationAcceptHandler`.

### Security
- **Until it is accepted, an invited account is an ordinary passwordless
  row**, so magic-link login reaches it as it reaches any account, for whoever
  reads the invited mailbox — the same trust the invitation rests on, and the
  way in for a deployment that accepts invitations by magic link.
  **`/forgot-password` does not reach it**: while an invitation still reserves
  the account (no password, no factor, the address unverified, an invitation
  outstanding, expired or not) the route answers as for an unknown address and
  sends nothing, and `/reset-password` refuses a token for it. A reset would
  have set a password on an unverified address — refused by the login outside
  lazy mode — on an account the invitation could then no longer activate,
  locking the invitee out of both; an invitee who signed in by magic link has a
  verified address and resets as anyone does. Revoking deletes the account only
  if nobody has used it, which closes the remaining door on an account nobody
  claimed; an account the invitee signed in to is kept, and removing it is an
  explicit `DELETE <admin>/api/users/{id}`. An expired invitation stays listed
  (as `expired`) until it is revoked, and its account with it: the TTL bounds
  the token, not the account, so an offer meant to lapse is revoked. Accepting
  marks the address verified, on the
  strength of the token having reached the mailbox; a host that turns on
  `RevealInvitationToken` and hands tokens over another channel takes that on
  itself. Under `Require2FA` without `EnrolOnLogin` the acceptance answers
  `2FA_SETUP_REQUIRED` with a token no route completes, as the login does: an
  invite-only deployment that wants invitees to enrol at acceptance turns
  `EnrolOnLogin` on, knowing it is trust on first use.

## [0.14.0] - 2026-11-21

Closed registration for invite-only deployments, an enforced second factor at
login with an opt-in forced enrolment, and machine access to the admin API with
the user writes resolving their tenant (#101, #102, #104).

No change alters what an existing deployment or its clients see without a
configuration change: closed registration (`HTTPConfig.ClosedRegistration`),
forced enrolment (`Config.EnrolOnLogin`, off by default; it is trust on first
use, see Security) and machine access (`AdminOptions.MachineAccess`) are all
opt-in. Hosts that call `CompleteTOTPEnrolment` or implement the enrolment
store hooks directly should read Changed. The `amr`/`auth_time`/`mfa_at`
claims and the step-up route (#103) are not in this release: they are held back
by an open security review.

### Added
- **Closed registration: `HTTPConfig.ClosedRegistration`.** Set, none of the
  four adapters mounts `POST <prefix>/register`, which then answers the
  router's `404` exactly as the reference does when the host supplies no
  `onRegister` hook (`auth.router.ts:712-715`); `GET <prefix>/ui/config`
  answers `features.register: false` (`ui.router.ts:115`), so the built-in
  UI's login page hides its sign-up link; and the OpenAPI document an adapter
  serves leaves the path out. `OpenAPIInfo.ClosedRegistration` is the matching
  flag for a host that generates the document itself, and
  `(*nethttp.Adapter).OpenAPIInfo()` reads it off the mount.
  `HTTPConfig.RegisterMounted()` is the one condition the four adapters read —
  neither `ResourceServer` nor `ClosedRegistration` set — and `RegisterRoute`
  names the path. `Service.Register` and `Auth.Register` are untouched, so an
  invite-only deployment still creates accounts through its own invitation or
  admin flow. The flag closes one of two self-registration paths: an OAuth
  callback still creates an account under `OAuthProvisioning.AutoCreate`, which
  `DefaultOAuthProvisioning` turns on, so such a deployment sets
  `AutoCreate: false` too. The `<prefix>/ui/register` page is still served, as
  the reference serves it without a hook. Unset — the default — nothing
  changes. The `register-route-is-always-mounted` deviation now describes the
  flag, and its "not available from configuration" note is retired.
- **Forced second-factor enrolment at login, behind `Config.EnrolOnLogin`
  (`WithEnrolOnLogin(true)`), off by default.** Under `Config.Require2FA`
  (`WithRequire2FA(true)`) or a user's own `Require2FA` flag, a login by an
  account with no factor to present still opens no session and answers the
  reference's `403 {"requires2FASetup":true,"tempToken":…,"code":"2FA_SETUP_REQUIRED"}`.
  With the option on, that `tempToken` can now be used. It is an **enrolment
  token**, a third token type beside the access and step-up tokens, accepted by
  `POST <prefix>/2fa/setup` and `POST <prefix>/2fa/verify-setup` (as the
  body's `tempToken`, or as `Authorization: Bearer`, which is how a client
  written against the reference sends it) and refused everywhere else. A
  `verify-setup` that completes with it stores the factor and opens the session
  exactly as `POST <prefix>/2fa/verify` does — the session cookies, or
  `accessToken`/`refreshToken` under `X-Auth-Strategy: bearer` — and raises
  `identity.user.2fa.enabled` then `identity.auth.login.success` with
  `method: "totp"`. Voluntary enrolment with an access token is unchanged and
  opens no session. Until now the setup answer had no route that could complete
  it, and an account under a mandatory policy had to be enrolled out of band —
  which stays the behaviour with the option off.
  - **The secret is the server's.** `/2fa/setup` with an enrolment token
    answers a secret derived from the token (an HMAC under `Config.Secret` of
    its tenant, subject and id, 160 bits), and `verify-setup` with that token
    accepts that secret and no other: an empty secret, an all-zero key, the RFC
    6238 test key, a secret of the client's own or another token's secret is
    `400 "Invalid TOTP code"` and enrols nothing, since the session that follows
    claims the factor.
  - **The token is bound to the password that minted it**: it carries an HMAC
    of the stored hash (a `cred` claim), so once the password changes every
    enrolment token minted before is `401 INVALID_TEMP_TOKEN`. It lives
    `Config.TempTokenTTL`, the login's email-verification gate is applied again
    on every use, and it is honoured only while the login would still answer
    `2FA_SETUP_REQUIRED` for its user, so it dies the moment a factor exists: a
    replay after a successful enrolment, or a second outstanding token, is
    `401 INVALID_TEMP_TOKEN`.
  - New: `Config.EnrolOnLogin`, `WithEnrolOnLogin`, `Auth.EnrolOnLogin`,
    `Service.VerifyEnrolmentToken`, `Service.NewForcedTOTPEnrolment`,
    `Service.CompleteTOTPEnrolment` (with `Auth` delegates),
    `Auth.TOTPEnrolmentCaller` (the gate the four adapters put on the two
    routes under the option), `TOTPEnrolmentCaller`, `TOTPEnrolmentRequest`,
    `TOTPEnrolmentHTTPError` and `(*nethttp.Adapter).EnrolmentGate`.
  - Registered as the deviation `forced-enrolment-opens-a-session`: the
    reference's `tempToken` reaches the enrolment routes because it is a full
    access token, and its `verify-setup` never opens a session.

### Security
- **`EnrolOnLogin` is trust on first use, which is why it is off by default.**
  With it on, whoever holds an unenrolled account's password — a leaked
  invitation or initial password, or the password of an account whose factor an
  administrator has just reset — binds a factor of their choosing and gets a
  full session, and the owner's next login is a challenge they cannot answer.
  Before this release such an account could not sign in at all. Turn it on
  where the first sign-in with the password is the owner's by construction, and
  reset the password together with the factor; deployments that enrol out of
  band leave it off and see no change.

### Changed
- **Only with `EnrolOnLogin`: the `tempToken` of a `2FA_SETUP_REQUIRED`
  answer is no longer a step-up token**, so the step-up routes refuse it with
  their own answer for a bad `tempToken`: `POST <prefix>/2fa/verify`
  `401 INVALID_ACCESS_TOKEN` (it answered `400 "User not found or 2FA not set
  up"`, and still does with the option off), the SMS and magic-link routes in
  `mode: "2fa"` `401 INVALID_TEMP_TOKEN` (they answered for the missing phone
  number, the missing sender or the bad code). The token never completed any of
  them — the account it names has no factor to present — so only the status of
  a dead end moves, and only for a deployment that opts in. The challenge
  `tempToken` of an account that has a factor is unchanged.
- **Only with `EnrolOnLogin`: `POST <prefix>/2fa/setup` and
  `POST <prefix>/2fa/verify-setup` authenticate themselves** instead of sitting
  behind the access middleware, on all four adapters, as `GET <prefix>/me`
  already does. A request that carries no enrolment token is answered exactly
  as before — `403 No access token provided`, `403 Invalid or expired access
  token`, `401 SESSION_REVOKED`, `403 CSRF_INVALID` for a cookie call without
  the header, and the credential before the body. With the option off both
  routes are mounted behind the middleware, as they always were.
  `(*nethttp.Adapter).TwoFactorSetup` and `TwoFactorVerifySetup`, mounted by
  hand, act for the user already in the request context when there is one —
  `Middleware`'s, or a host's own through `auth.ContextWithUser` — exactly as
  before, and authenticate the request themselves only when there is none.
  Behind the adapters' own mount under the option they always authenticate the
  request themselves: a user an outer middleware injected is not a credential
  there, as it was not behind the access middleware.
- **Machine access to the admin API: `AdminOptions.MachineAccess`**, a
  `func(*http.Request) (principal string, ok bool)` the host supplies. It is
  asked first on every guarded admin request, ahead of the session policy and
  the legacy secret. A non-empty principal with `ok` grants the request with no
  token, cookie, user-store read or policy evaluation;
  `AdminMachinePrincipalFromContext` hands the principal to the handler; and
  `EventAdminMachineAccess` (`identity.admin.machine.access`, outside the
  reference's `EventNames` vocabulary) is raised with the principal, the method
  and the path, carrying the request's provenance — the audit trail of every
  machine-authenticated admin call. `ok` false, or an empty principal (logged),
  leave the request to the guard unchanged; nil is the reference's guard. The
  machine path reads no cookie, so a machine caller sends no CSRF pair.
  `AdminMounted` still requires an `AccessPolicy` or a `Secret`; a deployment
  for machines only configures a policy that admits no session. No credential
  implementation ships: the host verifies its own (an IAM-signed request, a
  mutual-TLS peer, a key). The function must not trust a credential a browser
  presents on its own — a cookie, a client certificate, a network position —
  and as a backstop it is not asked about a request a browser originated (an
  `Origin` header, or `Sec-Fetch-Site` other than `none`), which meets the
  session policy instead. With no event bus each grant is written through
  `Config.Logger`. Registered as the deviation
  `admin-machine-access-is-a-host-seam`.

### Fixed
- **`DELETE <admin>/api/users/{id}` and `POST <admin>/users/{id}/promote`
  with `method=flag` reach a user stored under a tenant.** Both passed the
  empty tenant to the store, so in a multi-tenant deployment the console
  listed users it could neither delete nor flag (500). They now resolve the
  tenant through `UserLookupStore`, as `GET <admin>/api/users/{id}` already
  did, and write the row the listing shows. A store without the capability,
  and an id no tenant holds, keep the empty tenant, so a single-tenant
  deployment and an unknown id answer exactly as before. The
  `admin-user-detail-spans-tenants-only-through-a-lookup-store` entry now
  covers the two writes. **This widens what an administrator can write:** the
  two routes now reach users in every tenant, as the reads already did. A
  deployment whose access policy admits per-tenant administrators (for example
  `AdminIsAdminFlag` set on a tenant's own row) should check that it means
  them to delete and promote across tenants.

## [0.13.0] - 2026-11-20

Parity fixes from the audit against `@awesome-lang-auth/node` 1.10.8, a
signing key of its own for refresh tokens, and a token endpoint for IdP mode
that verifies PKCE, accepts `client_secret_basic` and serves the
`refresh_token` grant (#96, #97, #98, #99).

**This release is breaking**, as a pre-1.0 minor may be. Five changes alter
what a deployment or its clients see without any change to their
configuration; each is marked BREAKING below:

- OAuth: an address another account already holds is answered with the
  account-conflict flow and is no longer linked (#99, #36). The default
  `OAuthProvisioning` is now `{AutoCreate: true, OnEmailMatch: "conflict"}`.
  A host that relied on linking sets `OnEmailMatch: "link"` explicitly, and
  should pair it with `RequireVerifiedEmail`.
- `POST <prefix>/register` no longer opens a session: it answers
  `201 {"success": true, "userId": "…"}` and the client logs in afterwards
  (#98, #21). `WithIssueSessionOnRegister(true)` restores the session.
- The adapters' auth gate trusts the access token and reads no user store
  (#98, #31). A deleted user's token passes it until it expires, unless
  `SessionCheckOn` is `allcalls` and the session was revoked, and the routes
  that look the user up answer `404 {"error": "User not found"}`. A
  `UserStore` must return `ErrUserNotFound` for a missing row, and
  `PasswordHash` from `GetUserByID`.
- `POST <prefix>/login` without an email or a password answers
  `400 {"error": "Email and password are required"}` with no code, where it
  answered `401 INVALID_CREDENTIALS` (#96, #34).
- IdP `POST <prefix>/token` refuses with RFC 6749 §5.2 JSON bodies, issues a
  `refresh_token` only for `offline_access`, enforces S256 PKCE on a code
  issued with a challenge, and requires PKCE of public clients (#97, #14).

### Added
- **Verify a magic link without opening a session (#32):
  `Service.ConsumeMagicLink` and `Service.CompleteMagicLinkLogin`**, with
  `Auth` delegates. `ConsumeMagicLink` verifies the link, burns it and answers
  its owner — no session, no token, no event, no change to the email-verified
  flag — so a caller can refuse on a predicate of its own (tenant membership, a
  device binding, a risk score) before anything is in the store.
  `CompleteMagicLinkLogin` then opens the session and raises
  `identity.auth.login.success` with `method: "magic-link"`. This is the
  reference's order: the strategy verifies and clears the link, and the router
  decides before it reaches `issueTokens` (`magic-link.strategy.ts:36-52`,
  `auth.router.ts:1741-1747` at v1.10.8). `VerifyMagicLink` and
  `VerifyMagicLinkForUser` are now built on the two and answer exactly as
  before, on every route. The email-verified side effect lives in
  `VerifyMagicLink`, the login wrapper, and is no longer inferred from whether
  an owner id was passed, which also settles #33.
- **Registration may open a session, chosen by the instance admin (#21):
  `Config.IssueSessionOnRegister` and `WithIssueSessionOnRegister(bool)`.**
  The family option of the same name (the family spec "register may open a
  session"), **off by default**, as in the reference and in the spec: see the
  `BREAKING (wire)` entry under Changed. On, a successful
  `POST <prefix>/register` also delivers a session exactly as a successful
  `POST /login` does — the access and refresh cookies in cookie mode,
  `accessToken` and `refreshToken` in the body in bearer mode, a session row,
  and `identity.auth.login.success` raised after `identity.user.created`.
  Even on, the login's gates win: under `EmailVerificationModeStrict` the new,
  unverified account gets the plain `201` and no session, and under
  `Require2FA` the registration does not skip the second factor either. The
  service logs once at startup when the option and strict are configured
  together. A refused registration never issues anything. Adapters write the
  answer through the new `HTTPConfig.WriteRegistration`. The compatibility
  note `register-issues-a-session` now describes the option as an opt-in
  addition: with it off, the port answers what the reference answers.
- **`Config.RefreshSecret` and `WithRefreshSecret` — a signing key of its own
  for refresh tokens** (#25). It is the reference's `refreshTokenSecret`
  (`auth-config.model.ts:148`, `token.service.ts:25-29`): set, it signs and
  verifies every refresh token, while access tokens and the 2FA step-up token
  stay on `Config.Secret`. A component holding the access secret can then no
  longer mint refresh tokens, and rotating the refresh secret alone signs every
  session out while access tokens already issued run to their expiry. Empty
  means `Config.Secret`, which is how refresh tokens were signed until now, so
  a deployment that does not set it sees no change. Setting it on a running
  deployment invalidates every outstanding refresh token once. Recorded as the
  `refresh-secret-falls-back-to-secret` deviation.

  **Planned for v1.0.0:** node 1.10.3 refuses to construct its router when
  `refreshTokenSecret === accessTokenSecret` and a session store is configured
  (`auth.router.ts:843-844` at 1.10.8). This release does not, because every
  deployment that predates `RefreshSecret` has the two equal; v1.0.0 will refuse
  it, so a deployment should set `WithRefreshSecret` to a distinct value before
  upgrading to it.
- **The IdP token endpoint verifies PKCE, accepts `client_secret_basic` and
  public clients, and implements the `refresh_token` grant** (#14). None of
  it has a counterpart in the reference, whose IdP mode is the JWKS route
  alone. The rules come from the specifications, and the surface is recorded
  as the `idp-mode-adds-an-oauth-authorization-server` deviation.
  - **PKCE.** A code issued with an `S256` `code_challenge` is redeemed only
    with the matching `code_verifier` (RFC 7636 §4.6). A missing or wrong
    verifier is `400 invalid_grant` and burns the code. Discovery advertises
    `code_challenge_methods_supported: ["S256"]`.
  - **`client_secret_basic`** beside `client_secret_post` (RFC 6749 §2.3.1),
    both advertised in `token_endpoint_auth_methods_supported`. A request
    using both is `400 invalid_request`. A failed Basic attempt is
    `401 invalid_client` with `WWW-Authenticate: Basic`. Client secrets are now
    compared in constant time.
  - **Public clients.** An `IDPClient` with no `ClientSecret` authenticates by
    `client_id` alone, and discovery then advertises `none`. Any secret it
    presents is refused. It must use `S256` PKCE at `/authorize`
    (RFC 9700 §2.1.1). It may hold refresh tokens because they rotate
    (RFC 9700 §4.14.2).
  - **The `refresh_token` grant.** A refresh token is issued only when the code
    was granted `offline_access` (OIDC Core §11, now in `scopes_supported`).
    - The token is opaque and single use. Each refresh returns a new one with
      a new access token for the same session.
    - A token is `400 invalid_grant`, and every token of that grant is revoked
      (RFC 9700 §4.14.2), when it is presented again, presented by another
      client, or presented after its session ended, or after its user was
      deleted: a `UserStore` answering `ErrUserNotFound` (#31). A code redeemed
      after its user was deleted is `400 invalid_grant` too.
    - Any other store error is a `500 server_error` and revokes nothing.
    - `scope` narrows and never widens (`400 invalid_scope`).
    - A grant lasts as long as its session, `Config.RefreshTokenTTL`.
    - The state lives in the new `IDPRefreshTokenStore` interface, set as
      `IDPConfig.RefreshTokens`. Its doc comment is the implementor's
      contract, including the DynamoDB transaction a consume needs.
      `MemoryIDPRefreshTokenStore` is the in-process default, and the IdP
      logs once when it is serving from it.
    - `IDPConfig.DisableRefreshTokenGrant` turns the grant off.
    - Discovery advertises `grant_types_supported`, and lists
      `refresh_token` only while the grant is served.
  - **A replayed authorization code revokes the session and the refresh
    tokens it produced** (RFC 6749 §4.1.2). This needs a code store that
    implements the new optional `AuthCodeReplayStore`, which
    `MemoryAuthCodeStore` does. With any other store a replay is refused as
    before and nothing else happens.

### Changed
- **BREAKING (behaviour) — the default OAuth provisioning policy answers an
  address another account holds with the account conflict, not a link**
  (#36). `DefaultOAuthProvisioning()` is now `{AutoCreate: true, OnEmailMatch:
  "conflict"}`, and an empty `OnEmailMatch` means `"conflict"` too, so a policy
  that leaves the mode out can never link by address. It applies to every
  wiring whose `OAuthWiring.Provisioning` is nil and to
  `OAuthService.HandleCallback`. Through 0.12.0 the default was `"link"`: a
  provider account nobody had linked, asserting an address that an account
  already held, was linked to that account and signed into it, whether or not
  the provider had verified the address. Against a provider that lets a user
  type any address, that handed the account to whoever registered the
  victim's address there. The new default is the `findOrCreateUser` the
  reference documents (its `README.detailed.md`, "OAuth Strategies"). The
  callback stashes the conflict when `OAuthWiring.PendingLinks` is set and
  redirects to `/account-conflict`, and the link is made only after
  `/link-request` and `/link-verify` have proven the address by mail. Account
  creation and existing provider links are unchanged.

  A host that relied on linking by address sets `OnEmailMatch: "link"`
  explicitly (or calls `HandleCallbackWithPolicy` with it). It should add
  `RequireVerifiedEmail: true` unless every provider it uses verifies
  addresses. `"link"` itself is unchanged and applies no verification check of
  its own. The `oauth-provisioning-is-a-policy-not-a-function` compatibility
  note now describes the new default.

  The conflict redirect and event now match the reference at 1.10.8. The
  `Location` is built on the state's bare origin (or the default site URL),
  not on the post-login redirect, so a flow begun with `return_path` no longer
  lands on `<origin><return_path><prefix>/account-conflict`. The new
  `OAuthCompleteResult.ConflictOrigin` carries that origin, and the net/http
  adapter (which the chi, gin and echo adapters mount) uses it. `provider` and
  `email` are escaped as `encodeURIComponent` escapes them, so an apostrophe
  stays bare and a space is `%20`. The `identity.auth.oauth.conflict` event
  cuts `email` to 320 UTF-16 code units, as the reference's
  `oauthConflictEventData` does.
- **BREAKING (wire) — `POST <prefix>/register` no longer logs the new account in
  by default (#21).** The port used to open a session on every successful
  registration: cookies in cookie mode, `accessToken` and `refreshToken` in the
  body in bearer mode, a session row. It now answers what the reference
  answers, `201 {"success":true,"userId":"…"}` and nothing else, and the client
  logs in with `POST /login` afterwards. `Service.Register` returns zero
  `AuthTokens` unless the option is on. A deployment that wants the old
  behaviour says `WithIssueSessionOnRegister(true)` (or
  `IssueSessionOnRegister: true` on its `Config`); the login's gates — strict
  email verification, `Require2FA` — still win over it. A client that relied
  on being logged in straight after registering — the Angular client's next
  session check used to succeed on the cookies the registration set — now goes
  to its login form, as it does against the reference.
- **`Service.ChangePassword` lets an account with no password set one (#30).**
  An OAuth-only or magic-link-only account used to get
  `ErrInvalidCredentials` from the service whatever it sent, because the
  current password was compared unconditionally. The service now follows the
  reference's `/change-password` (`auth.router.ts:1465-1500` at v1.10.8): the
  comparison runs only when the account has a password, and an account
  without one sets its first password with `NewPassword` alone. An account
  that has a password keeps the check, and an absent current password is
  refused like a wrong one. `(*Auth).ChangePassword`, which used to carry the
  passwordless half for the HTTP route only, is now a plain delegate, and the
  passwordless path now raises `identity.user.password.changed` as the
  reference does.

  **Security consequence, the reference's own:** whoever holds a valid access
  token of a passwordless account can now give that account a password
  through the service, as they already could through the HTTP route. An
  embedder that calls `Service.ChangePassword` directly and wants a stronger
  proof for that case has to ask for it before the call.

  "Has a password" is what `POST /login` would check, so an account whose
  credential lives behind `Config.PasswordVerifier` is not passwordless: a
  current password that does not verify against the stored hash is passed to
  the verifier, as the login passes it (migration included), and with a
  verifier configured an account with no stored hash at all must present its
  current password and pass it there too — its credential may be a row not
  migrated yet, or one the verifier keeps owning. Only an account with no hash
  on a deployment with no verifier sets its first password without one; on a
  deployment with a verifier such an account uses `POST /forgot-password`.
  `UserStore.GetUserByID` must return `PasswordHash` for this decision, and its
  contract now says so.

  The route also takes the reference's v1.10.8 order: an absent `newPassword`
  is `400 {"error":"New password is required"}` for every account, before the
  current password is looked at (the service returns the new
  `ErrNewPasswordRequired`). An account with a password used to get the
  port-only `400 WEAK_PASSWORD` there. The port's password policy now runs
  last, so a wrong current password is `401` even when the new one is too
  short.

- **BREAKING (behaviour) — the auth gate trusts the access token and reads no
  user store (#31).**
  Every adapter's `Middleware()` used to resolve the user through the store,
  so a valid, unexpired access token whose user had been deleted got
  `403 "Invalid or expired access token"` on every protected route. It now
  calls the new `Service.VerifyAccess` (and `Auth.VerifyAccess`), which
  verifies the token, keeps the `SessionCheckOn=allcalls` check — a revoked
  session is still `401 SESSION_REVOKED` — and builds the user from the
  verified claims, as the reference's `createAuthMiddleware` does
  (`auth.middleware.ts:44-61` at v1.10.8). Each handler answers for a missing
  user itself: `GET /me`, `/change-password`, `/send-verification-email` and
  `/change-email/request` answer the reference's
  `404 {"error":"User not found"}` (`auth.router.ts:1182-1185`, `:1471-1474`,
  `:1519-1521`, `:1591-1594`), and `/2fa/setup` answers `200`, labelling the
  enrolment with the address the token carries (the new
  `Service.NewTOTPEnrolment`), as the reference reads `req.user.email`.
  Only a missing row is the 404: `UserStore.GetUserByID` now reports one with
  `ErrUserNotFound` (`MemoryUserStore` does), and any other store failure on
  those routes is the reference's generic `500`, as its throwing `findById` is
  — a host store that reports a missing row with an error of its own gets the
  `500` until it returns `ErrUserNotFound`. Routes whose handler writes the
  user store without looking the user up first answer what the store answers;
  with `MemoryUserStore`, which refuses a write to a missing row, that is the
  detail-free `500 {"error":"Internal server error"}` on `PATCH /profile`,
  `POST /add-phone`, `POST /2fa/verify-setup` and `DELETE /account`, with no
  event raised. `POST /2fa/disable` re-reads the user and fails closed: a
  missing user (deleted, or no longer in the token's tenant) is `404`, any
  other read failure `500`, never a fall-through to the disable (the new
  `Auth.TwoFactorDisableUserRefusal`, which the four adapters share).

  What this breaks for host code behind `Middleware()`. The user a handler
  reads with `UserFromContext` is now the token's principal, not the stored
  row:
  - built from the token: `ID`, `TenantID`, `Email`, `Role`, `LoginProvider`,
    `IsEmailVerified`, `IsTOTPEnabled` — each **as of the token's mint**, so a
    role demotion, a verified address or a tenant move shows on host routes
    only after the next refresh, at most `AccessTokenTTL` later; a
    `BuildTokenClaims` hook that overrides `role` or `email` now decides them
    in context, and a non-string `role` claim reads as `""`;
  - from the optional stores, as before: `Metadata`, `Roles`, `Permissions`,
    `Tenants`;
  - zero, always: `IsAdmin` (so a `user.IsAdmin` check now always answers
    false), `Require2FA`, `TOTPSecret`, `PasswordHash` (so a
    `PasswordHash == ""` test now answers "passwordless" for everyone),
    `FirstName`, `LastName`, `PhoneNumber`, `CreatedAt` and the other
    stored-row fields.

  Host code that authorises on any of those must read the store itself, or
  call `Auth.Authenticate` (which still loads the stored row); admin checks
  belong behind the admin guard, which does its own store read. `Service.Me`
  returns the new `ErrUserNotFound` for a deleted user, where it returned
  `ErrInvalidToken`. And deleting a user no longer locks out the access tokens
  already issued to them: they keep passing the gate until they expire, unless
  `SessionCheckOn` is `allcalls` and the session was revoked, which
  `DeleteAccount` does first. That is the reference's posture.
  `Service.Authenticate` is unchanged and still reads the store, for the IdP's
  `userinfo`, `/link-request`, and any host that wants deletion to take effect
  at once on its own routes.

  `ErrUserNotFound` matches `ErrInvalidCredentials` under `errors.Is`, which
  `ChangePassword`, `SendVerificationEmailToken` and `RequestEmailChange`
  returned for a missing user before, so a caller testing for it still
  matches there.
  `/change-email/request` now checks `PASSWORD_REQUIRED` against the stored
  row inside `Auth.RequestEmailChange` (the new `ErrPasswordRequired`), after
  the `409` and the `404` as in the reference, where it used to run first; an
  address in use is therefore `409` even for an account with no password.
  `Service.RequestEmailChange` itself does not make that check, as before.
- **BREAKING (wire) — IdP `POST <prefix>/token` no longer returns the
  session refresh token** (#14). The response used to always carry the
  session's own HS256 refresh token, which worked at `POST <prefix>/refresh`
  and `POST <prefix>/logout`. Now `refresh_token` is present only when the
  code was granted `offline_access`, and it is the grant's opaque token,
  redeemed at `token` with `grant_type=refresh_token`. Every code exchange
  still opens a full session that lives `Config.RefreshTokenTTL`, 30 days by
  default. Nothing the relying party holds can end that session: there is no
  revocation endpoint (RFC 7009) yet, so it ends when it expires, when it is
  revoked through the session or admin surface, or when its code is
  replayed.
  - **Who is affected:**
    - relying parties that used the returned `refresh_token` at `/refresh`
      or `/logout`: they ask for `offline_access` and use the refresh grant;
    - every host that serves `/token` from more than one process. The grant
      defaults to an in-process store, so it has to set
      `IDPConfig.RefreshTokens` to a shared store or set
      `IDPConfig.DisableRefreshTokenGrant`. That includes
      **awesome-lambda-auth's IdP mode**: until it ships a DynamoDB
      `IDPRefreshTokenStore`, a refresh fails whenever it reaches another
      execution environment, and reuse detection works only within one.
- **BREAKING (wire) — IdP `POST <prefix>/token` refusals are RFC 6749 §5.2
  JSON** (#14). Refusals used to be a plain-text line with the error code.
  Now they are `{"error":"invalid_grant","error_description":"…"}`, with
  `Cache-Control: no-store` and `Pragma: no-cache` on every answer (§5.1,
  §5.2). The status codes are unchanged except the one below.
  - Every `invalid_grant` carries the same description, so it reveals
    nothing about the state of a code or token; the reason is logged.
  - `authorize` and `userinfo` still refuse in plain text.
- **BREAKING (wire) — IdP `POST <prefix>/token` enforces RFC 6749 and
  RFC 7636/9700 on requests it used to accept** (#14).
  - `POST` only. `GET`, `PUT` and `DELETE` used to answer `400
    unsupported_grant_type`; they are now `405` with `Allow: POST`.
  - A `client_id`, `client_secret`, `code`, `code_verifier` or
    `refresh_token` in the URL query is `400 invalid_request`. They used to
    be read from the query.
  - `redirect_uri` is required and must match the authorization request's
    (§4.1.3). A relying party that omits it at `token` now gets
    `invalid_grant`.
  - A `code_verifier` sent for a code issued without a challenge is
    `invalid_grant`. This is the PKCE downgrade RFC 9700 §2.1.1 requires the
    server to catch.
  - `authorize` refuses a `plain` PKCE method, a `code_challenge` with no
    method (RFC 7636 §4.3 reads that as `plain`), and a malformed challenge,
    with the RFC 6749 §4.1.2.1 `error=invalid_request` redirect. They used to
    be accepted and never checked.
  - A client registered with no secret used to authenticate with an empty
    one. It is now a public client: see Added.
  - `NewIDP` refuses an empty or duplicate `ClientID`. A duplicate used to
    replace the earlier registration silently.

### Deprecated
- **`ChangeEmailInlineError` (#31).** `Auth.RequestEmailChange` makes the
  check itself now, against the stored row and in the reference's order; the
  user in context carries no password hash, so the helper would refuse every
  account. The adapters no longer call it.
- **`ChangePasswordInlineError` (#30).** `Service.ChangePassword` makes the
  check itself now, for every account and in the reference's order, and the
  adapters no longer call it.

### Fixed
- **`README_DETAILED.md` §HTTP Adapters now documents the adapters that exist
  (#16).** The section showed `chi.New(svc)`, `gin.New(svc)`, `echo.New(svc)`
  and `adapt.RequireAuth`, and claimed a list of per-route handlers that every
  adapter provides. None of these exist. It now documents what the code has:
  - `nethttp`, `gin` and `echo` take an `*auth.Auth` through
    `New`/`NewWithConfig`. `chi` has only package functions.
  - Routes are mounted as a whole by `Mount`/`MountWithConfig`.
  - The middleware and the context reader each adapter exposes.
  - Only `nethttp.Adapter` exports individual handlers, and `Mount` is the
    supported way to serve them.

  Every sample compiles against this release. The admin note under
  `HTTPConfig.RateLimiter` said no admin router existed. It now describes
  `AdminOptions.RateLimiter`, which covers the promote route only. The `Config`
  listing had three wrong defaults. They now match `DefaultConfig`:
  `RefreshTokenTTL` is 30d, not 7d. `ClockSkew` is 30s, not 5s.
  `EmailChangeTTL` is 1h, not 24h. The listing also gains `Issuer`'s default
  and the `TempTokenTTL`, `Uploads` and `Events` fields it was missing.
  Documentation only; no code changes.
- **An empty request body is no longer `400 INVALID_BODY` on `/register`,
  `/login`, `/link-request` and `/link-verify` (#34).** The reference reads
  `req.body ?? {}` on every route since v1.10.5, so a bodyless request reaches
  each route's own per-field check. The port now does the same on all four
  adapters: `/register` answers `400 INVALID_INPUT`, `/link-request`
  `400 EMAIL_REQUIRED`, `/link-verify` `400 TOKEN_REQUIRED`. The adapters used
  to disagree, since echo's binder tolerated a zero-length body and the other
  three did not. Every body-reading auth route now decodes through the one
  shared `auth.DecodeOptionalJSON`, and the per-adapter step-up helpers are
  gone. Malformed JSON is still `400 INVALID_BODY` everywhere.

  `/login` also gains the reference's presence check. A body with no email or
  no password, an empty body included, now answers
  `400 {"error":"Email and password are required"}` with no code, where it
  used to answer `401 INVALID_CREDENTIALS` (`auth.router.ts:996-1000` at
  v1.10.8). The check runs in the route before the service, so it raises no
  `identity.auth.login.failed` event, as in the reference. `Service.Login`
  itself is unchanged.
- **`MemoryLinkedAccounts.Save` no longer leaves a stale link behind when it
  re-points a binding (#37).** Saving a `(provider, providerID)` pair that
  another user held, under a new id, overwrote the pair's lookup but left the
  old owner's `ListForUser` entry in place, where no id could reach or delete
  it. `Save` is now an upsert on the pair: whatever it supersedes — the link
  that held the pair, or the previous version of the same id — is gone from
  `FindByProvider`, `ListForUser` and `Delete` alike. It still does not refuse
  the re-point, because the reference's `linkAccount` is an idempotent upsert
  that raises no conflict of its own (`linked-accounts-store.interface.ts:58-63`
  at v1.10.8). The contract is now written on `LinkedAccountStore`, so a host
  store knows it keys on the pair.
- **Profile names and the phone number are stored as sent (#35).**
  `Service.UpdateProfile` trimmed `firstName` and `lastName`, and
  `Service.UpdatePhoneNumber` trimmed the number, so `PATCH /profile` and
  `POST /add-phone` stored something other than what the client sent. The
  reference passes both to its store untouched (`auth.router.ts:1214-1215` and
  `:1229-1234` at v1.10.8), and now so does the port. One consequence is
  visible: a phone number of only whitespace used to be trimmed to the empty
  string and so cleared the number; it is now stored as sent, as in the
  reference, where only `null` clears. A store that wants normalised values
  normalises them itself. `POST /sms/send` and the login challenge's
  `available2faMethods` now test the stored number untrimmed too, as the
  reference does (`auth.router.ts:1830`, `:1015`) and as `Service.SendSMSCode`
  already did, so a number of only spaces is a number there as well.

## [0.12.0] - 2026-09-30

The admin user detail across tenants, and the deprecation of the one exported
surface this library ships with no authorization at all. The last `0.x` release
before v1.0.0 will carry the module-path notice; this one does not.

### Added
- **`UserLookupStore` — find a user by id alone, whatever tenant it is in**
  (`store.go`). `FindUserByID(ctx, id)` is the reference's `findById(id)`
  (`user-store.interface.ts:5`): no tenant parameter, not even one where `""`
  means "all". It is optional, and a store without it still works everywhere.
  It exists because `GetUserByID` reads `""` as a literal tenant, and has to:
  `/me` and `/refresh` pass it the access token's `tid`, and an empty `tid`
  that matched every tenant would find accounts in any of them. The implementor's
  contract is on the interface. The one rule a store can get wrong is that it
  must never pick between two records sharing an id. It answers an error
  instead. `MemoryUserStore` implements it, and its `CreateUser` already
  refuses an id that another tenant holds.

  A key-value store cannot serve it from the `<tenantID>#<id>` directory index
  that `AdminUserStore.ListUsers` uses, because the id is the sort key's suffix.
  It needs an item keyed on the id alone. The interface doc sets out the two
  ways to have one.

### Fixed
- **`GET <admin>/api/users/{id}` now finds users that `GET <admin>/api/users`
  lists under another tenant.** The listing reads `""` as every tenant; the
  detail route asked `GetUserByID(id, "")`, where `""` is a literal. So a
  deployment that stored users under a tenant got a console whose table linked
  to 404s. The route now uses `UserLookupStore` when the store has it. Without
  it, the route does what it did in 0.11.0. That fallback is recorded as the
  `admin-user-detail-spans-tenants-only-through-a-lookup-store` deviation,
  along with what it still leaves open: `DELETE <admin>/api/users/{id}` and
  `POST <admin>/users/{id}/promote` with `method=flag` still ask for the empty
  tenant. `GET <admin>/api/users/{id}/roles` is unchanged on purpose. Its
  tenant is a role assignment's scope, and the console assigns roles in the
  empty one.

### Deprecated
- **`MCPServer` and `NewMCPServer`** (`mcp.go`). The handler has no
  authorization of any kind: `auth_create_tenant`, `auth_create_role`,
  `auth_register` and `auth_login` answer anyone who reaches it. It is a v0.1
  addition outside the parity scope: the reference's MCP server is a separate
  package, and the family has retired it. The `examples/chi-postgres` app no
  longer mounts it on `/mcp`. It is removed in v1.0.0. A host that mounted it
  should remove the route now.

## [0.11.0] - 2026-09-12

The event plane, and the tools router on top of it. **This release carries the
line's breaking removals**; they are listed under Removed, with what a host does
instead.

It starts from a finding: `EventBus.Publish` had existed, documented and
working, with **zero call sites**. Everything downstream subscribed to a bus
that never spoke. So this release lays the `identity.*` vocabulary and the
request context an event carries, then gives the bus its first callers —
sixteen publication points covering nineteen of the twenty-six the family's
private development line raises, with a conformance test that makes
reachability a function of the file a citation names, so a live site that stops
publishing cannot be silenced by reclassifying it.

`WebhookDispatcher` and its invented `X-Signature-SHA256` are replaced by the
reference's format — `X-Webhook-Signature: sha256=<hex>` and its three
companions — with the reference's retry schedule and a `WebhookDeliverer` seam
below the format, so a host can put delivery on a queue without reimplementing
signing or the envelope. `SseHub` is replaced by the reference's `SseManager`:
connections rather than channels, server-chosen topics, per-connection
deduplication, heartbeats, and a distributor seam for the deployments where
in-process fan-out reaches nobody. Resume is reproduced faithfully, which means
it guarantees nothing — the reference reads `Last-Event-ID` nowhere and a
reconnection resumes from now.

`AuthTools` composes the four sinks in the source's order, and the tools router
mounts its five routes. Two postures are worth reading before deploying one: the
router declines the reference's unguarded default and requires an explicit
access decision, because `POST /track` attributes an event to any user it is
told about and fans it out to that user's stream and to outgoing webhooks signed
in the deployment's name; and `GET /stream` reproduces the reference's
credential-in-a-query-string, which is what `EventSource` obliges, with the cost
written where a reader will meet it.

The inbound webhook runs no script in this process and never will. The core
resolves the action allowlist — the intersection the reference computes, with a
failing or absent settings store yielding an empty list rather than a full one —
and hands script, body and that list across an `InboundScriptRunner` seam whose
every field is JSON-encodable. A host's sandbox is its own process and its own
privileges. No JavaScript engine is in this repository, and none will be.

### Added
- **`POST <tools>/webhook/{provider}`, the inbound webhook, and the
  `InboundScriptRunner` seam** (`tools_webhook.go`). The port of
  `tools.router.ts:250-326` — the one route of this router with **no guard at
  all**, there and here: the caller is a third-party provider with no session
  to present, the reference spreads no `protect` onto it (`:251`) and its
  OpenAPI operation carries no `security` entry. **No JavaScript engine enters
  this repository.** The reference runs the administrator's `jsScript` in a
  `node:vm` sandbox in the API process; this package's dependency rule is
  stdlib plus `golang.org/x/crypto`, and an in-process interpreter would put
  script typed into an admin form in the same address space as the signing keys
  and the password hashes. So the core exposes `InboundScriptRunner` —
  `RunInboundScript(ctx, InboundScriptRequest) (InboundScriptResult, bool,
  error)` — and the host implements it out of process, where its own
  credentials are the sandbox. What crosses: the provider, the webhook id, the
  script, the **raw body** and the **resolved action allowlist**. What cannot:
  the webhook's secret, the settings store, the request headers, a callable of
  any kind. The allowlist is the intersection of
  `AuthSettings.EnabledWebhookActions` with `WebhookConfig.AllowedActions`
  (`webhook-action.ts:105`), resolved **in the core** because it is the
  administrator's policy — a runner may narrow it and must never widen it. The
  settings read reproduces the reference's `.catch(() => ({}))`, which fails
  into an *empty* allowlist: a settings store that is down, or absent
  altogether, means no actions rather than all of them. **A configuration with
  a script and no runner is refused** — `400 {"error": "Webhook processing
  failed"}`, nothing tracked — rather than acknowledged, so the provider
  redelivers instead of the event being lost silently; a runner that *fails* is
  refused the same way, while a script that *throws* is reported as "no result"
  and acknowledged, which is what the reference does. `ToolsOptions.OnWebhook`
  is the reference's `onWebhook` fallback (`:63-67`) and is where a host
  verifies the provider's signature — nothing else on this route authenticates
  anything, and the `X-Hub-Signature-256` header the reference's own document
  advertises is read by no line of its code. Two limits the reference leaves to
  its host and this route cannot: `ToolsOptions.WebhookMaxBytes` (100 KiB,
  `express.json()`'s default) and `ToolsOptions.ScriptTimeout` (5s, the
  reference's `vm` timeout — which there bounds only the synchronous prefix
  before the first `await`, and here bounds the whole run). Registered as
  `inbound-webhook-script-runs-out-of-process`.
- **`GET <tools>/telemetry`, the tools router's query endpoint**
  (`tools_telemetry.go`). The port of `tools.router.ts:226-245`, behind the
  same guard as `track` (`:227`) and mounted on the reference's two-part
  condition: the telemetry flag **and** a configured
  `ToolsOptions.TelemetryStore` (`:226`), so without a store the path answers
  404 rather than an empty list. Seven query parameters — `event`, `userId`,
  `tenantId`, `from`, `to`, `limit`, `offset` — become a `TelemetryFilter`;
  `sessionId` is *not* one of them, which is the reference's own destructure
  (`:233`). Nothing is clamped, so `?limit=1000000` is what the store is asked
  for, and an unparseable value is treated as absent — the answer
  `adminQueryInt` already gives, since `parseInt('abc', 10)` is `NaN` and
  `new Date('x')` is an Invalid Date and neither fits in an `int` or a
  `time.Time`. The body is `{"data": [...]}` in the reference's
  `TelemetryEvent` spelling — `event`, `data`, an ISO timestamp — which is this
  package's `trackedRecord` and not its `TelemetryEvent`. **The result is not
  scoped to the caller**: `userId` is a filter and not a claim, so any caller
  the guard admits reads every user's records, IP and user agent included. That
  is the reference's shape, and it is the sharpest illustration of why
  `tools-router-requires-an-explicit-guard-decision` exists.
- **`TelemetryFilter.Offset`** (`telemetry.go`), the reference's `offset`
  (`telemetry-store.interface.ts:38`), which arrived with the route that sends
  it. `MemoryTelemetryStore` applies it after every other filter and before
  `Limit` counts; a store that ignores it does not paginate, and its caller has
  no way to find out.

## [0.10.0] - 2026-09-12

The admin console. Fifty-one routes, split across five pull requests not by
count but by what a reviewer has to check in each: who gets in, then the reads
shape by shape, then the ordinary writes, then the eight routes that hold or
mint a credential, then uploads and the document.

The guard is the release's substance. Four access policies, the legacy bearer
secret, and three deliberate narrowings of the reference, each argued in the
register: a console with no access decision mounts nothing rather than serving
itself to anyone who can reach the port; the unauthenticated-GET branch reaches
the login shell alone, where in the reference it reaches every guarded GET that
accepts `text/html`; and the guard accepts only typed session tokens, where a
bare `jwt.verify` makes every token its secret signs an admin credential — the
2FA step-up token included.

Uploads arrive behind an `UploadStore` seam rather than a directory, composing
with the UI's read-only `Uploads` filesystem so a host wires one thing. The key
a client supplies is never used: it is derived, and the grammar the derivation
produces cannot spell a path separator, so traversal is impossible rather than
checked.

One route comes from the family's private development line rather than the
published reference — `POST <admin>/users/{id}/promote`, registered there
without the `/api` prefix its fifty siblings carry. Reproduced as written and
registered as such, so nobody reads it as an invention of this port.

The conformance suite now holds the mounted console and the development line's
registration list to each other in both directions, and holds the served
document to the mount with the reference's own sixteen omissions named one by
one rather than sampled.

### Added
- **`POST <admin>/users/{id}/promote`, and the admin surface closed at fifty-one
  routes** (`admin_promote.go`). The console's last route, and the one that
  grants the console: `{method?: 'flag' | 'role'}` defaulting to `'role'`.
  `method=flag` writes `User.IsAdmin` through the new `UserAdminFlagStore` seam
  — a narrow interface the core type-asserts, the way `UserTwoFactorPolicyStore`
  is — and answers the reference's
  `501 {"error": "IUserStore.update is required for method=flag"}` without one.
  `method=role` creates an `admin` role and assigns it, `404` without an RBAC
  store. Both answer `{"success": true, "method": <as sent>}` and publish
  `identity.role.assigned`.
  **It comes from the private development line, not the published reference**,
  which registers fifty admin routes and none of them this one — registered as
  `admin.router.ts:1030` there, and **not under `/api`**, unlike its fifty
  siblings. Reproduced as written; `POST <admin>/api/users/{id}/promote` is
  mounted nowhere. See the new
  `admin-promote-route-comes-from-the-development-line` deviation.
  **`AdminOptions.RateLimiter`** arrives with it: a second limiter slot, separate
  from `HTTPConfig.RateLimiter`, wrapping this route and no other and running
  *ahead* of the guard. The console's own login is deliberately unlimited on
  both lines.
  **The conformance set is closed.** `adapter/internal/wiretest/admin_promote.go`
  transcribes the development line's fifty-one route registrations line by line
  and asserts that the mounted set is exactly that — no route mounted that the
  source does not register, none registered that no family table mounts, each
  one probed against a real adapter mount, and the near misses refused.
- **The admin console publishes its four events** (`admin.go`,
  `admin_write.go`). `POST <admin>/api/users/{id}/roles` and
  `DELETE <admin>/api/users/{id}/roles/{role}` — mounted silent by U14 — now
  raise `identity.role.assigned` and `identity.role.revoked` beside the promote
  route's pair, which is all four of the development line's `publishAdminEvent`
  calls. U18's arithmetic moves from 19 + 7 = 26 to **23 + 3 = 26**; the three
  that remain are its `AuthConfigurator`, which this port has no counterpart for.
  **How event context reaches admin routes** — the question U12 left open — is
  answered by `(*Auth).publishAdminEvent`: the console sits outside
  `EventContextMiddleware` on both lines, so the correlation id, client address
  and user agent are read off the request at the publication site, which is
  exactly what the source's own `publishAdminEvent` does. No adapter changed.
- **The admin console's uploads, behind a store seam** (`upload_store.go`,
  `admin_upload.go`). `POST <admin>/api/upload/logo`,
  `POST <admin>/api/upload/bg-image`, `GET <admin>/api/upload/files` and
  `DELETE <admin>/api/upload/:filename` — the port of `admin.router.ts:989-1085`,
  multipart parsed with `mime/multipart` because the dependency rule is stdlib
  plus `golang.org/x/crypto` and `multer` is neither.
  **The seam is the substance.** The reference writes into `uploadDir`, a
  directory on a local disk; `UploadStore` (`Put`, `List`, `Open`, `Delete`) is
  what a host implements instead, with `MemoryUploadStore` shipped and
  `WithUploadStore` / `Config.Uploads` to wire it. **Unconfigured is inert**: no
  store means the four routes are not registered at all, so they answer a plain
  `404` rather than a guarded `401`, the way `GET /api/templates/*` is
  registered only with a `TemplateStore`. `upload` is the last `adminFeatures`
  flag and it now follows the store.
  **One store serves both halves.** `UIOptions.Uploads` — the read-only `fs.FS`
  v0.9.0 added — still wins when set, and left nil `UIHandler` serves
  `<prefix>/ui/assets/logo/` and `<prefix>/ui/assets/uploads/` from the
  configured store through `UploadFS`, so the URL an upload answers with
  resolves against the same deployment with nothing wired twice.
  **Keys are derived, never accepted.** `adminUploadKey` is multer's own
  filename callback (`:1005-1013`) — `path.basename`, the `[^a-z0-9_-]gi`
  sanitiser over UTF-16 code units, forty characters, a millisecond stamp and a
  lowercased extension — and `ValidUploadKey` is the grammar every key satisfies:
  one path element of ASCII letters, digits, `.`, `_` and `-`, never leading `.`.
  No key can contain `/`, `\` or `:`, and none can be `.` or `..`, so traversal
  is not a check that passes but a string a key cannot be. The limits are the
  reference's `limits.fileSize` of 5 MiB and its seven-extension `fileFilter`,
  plus an outer bound on the whole request the reference does not have. Two
  deviations are registered: `admin-upload-refusals-answer-the-admin-envelope`
  and `admin-upload-base-url-is-derived-from-the-mount`.
- **The admin console's OpenAPI document and its Swagger page**
  (`openapi_admin.go`): `GET <admin>/api/openapi.json` and `GET <admin>/api/docs`
  under `AdminOptions.Docs`, and `GenerateAdminOpenAPISpec` — the port of
  `buildAdminOpenApiSpec` (`openapi.ts:672-1362`), the reference's **third**
  generator, beside `GenerateOpenAPISpec` and `GenerateToolsOpenAPISpec`.
  `(*Auth).AdminOpenAPIInfo` fills its eight flags from `adminFeatures`, so the
  document and the console's own tabs cannot disagree.
  **The pair carries no guard**, which is the one exception to a `guard` spread
  onto every other `<admin>/api/*` route (`:1499`, `:1517`). That asymmetry is
  reproduced rather than tidied — guarding it would answer `401` where the
  reference answers `200` — and the decision is put where a host makes it: the
  routes are off until `AdminOptions.Docs.Enabled` is set, the field says what
  enabling them publishes, and the generated document's own `security` blocks
  say it too. `docs-routes-are-opt-in` now covers all three routers. The page is
  `SwaggerUIHandler` unchanged, so its title says "Tools API" here as well —
  the third route this port reproduces that quirk on.
- **`POST <tools>/track/{eventName}` and `POST <tools>/notify/{target}`**
  (`tools_track_notify.go`). The tools router's first two feature routes
  (`tools.router.ts:140-160`, `:165-179`), both behind
  `auth.ToolsProtectMiddleware` where the reference spreads `...protect`, both
  answering `202 {"ok": true}` whatever the fan-out did. `track` takes `data`,
  `userId`, `tenantId`, `sessionId` and `correlationId` off the body — `userId`
  falling back to the authenticated principal on the context — and calls
  `AuthTools.Track`; `notify` takes `data`, `type`, `tenantId`, `userId` and
  `metadata` and calls `AuthTools.Notify`, which broadcasts to the single topic
  `{target}` names and to no other. Neither route re-implements any of the
  fan-out U21 pinned. `DisableTelemetry` and `DisableNotify` unmount their own
  route, so a switched-off group answers the router's `404` and not a handler's
  refusal — as does a name or target that is not exactly one path segment, and
  as does any method but POST.
- **The client address on `track` is a deviation**, and the substantive decision
  of this PR. The reference resolves it at the route as the left-most element of
  `X-Forwarded-For` with the socket as the fallback (`tools.router.ts:144`);
  this port reads `HTTPConfig.ClientIP` — the socket peer with its port stripped
  by default — so that one binary does not hold two address rules and a host's
  stated trust configuration is not overridden by the one route that writes the
  address into a durable record. The header is read nowhere, not even as a
  fallback. See `tools-track-ip-comes-from-the-configured-seam`; a deployment
  behind a proxy it operates sets `cfg.ClientIP` and gets the forwarded address
  here and on the auth router's events alike.
- **The bodies are decoded rather than cast**, which is the second deviation. A
  field of the wrong type — `{"data": 42}` on `track`, where `Track` takes a
  `map[string]any` — is a `400` carrying this router's own `{"error": ...}`
  envelope instead of a `202` that recorded a number or silently dropped it. An
  absent or empty body is still accepted, as `req.body = {}` is there. See
  `tools-request-bodies-are-typed`.
- **`notify` reaches the SSE channel and only that one**, reproduced rather than
  repaired: the route never reads `channels`, so `NotifyOptions.Channels` falls
  to its default `['sse']` on every request and the facade's `email` and `sms`
  channels are unreachable over HTTP (`tools.router.ts:168`, `:171-176`). A host
  that wants those calls the facade, where `Channels` is one field away — and a
  route that took a channel list off the wire would let whoever gets past the
  guard spend the deployment's mail and SMS budget.
- **The document and the mount grew together**: `GenerateToolsOpenAPISpec` gained
  the two path items (`openapi.ts:1385-1416`, `:1456-1490`), each with the `400`
  the reference's own item does not carry, and
  `adapter/internal/wiretest/tools.go` went from 21 cases to 31 — the two-way
  comparison between the served document and the mount now runs over five routes
  instead of three. U22's stop-point survives as `toolsFeatureRoutes`, which is
  down to the telemetry query and the inbound webhook.
- **`GET <tools>/stream`, the tools router's SSE endpoint** (`tools_stream.go`).
  The port of `tools.router.ts:184-221`: `503 {"error": "SSE not enabled"}`
  when the facade was built without a manager (`:193-196`), the authorised
  topics built from the authenticated principal with the client's `?topics=`
  accepted only as a subset (`:203-216`, which is `auth.StreamTopics` — this
  route parses the parameter and calls it), and the response handed to
  `SseManager.Serve` for the life of the connection. **A credential may be
  given in the query string**: `auth.ToolsSseTokenMiddleware` is the port of
  `extractSseToken` (`:185-190`), which copies `?token=` into an
  `Authorization: Bearer` header before the guard runs, because a browser
  `EventSource` cannot set headers. It is reproduced because the family's
  clients depend on it, and it is not a deviation — it is the reference's own
  behaviour — but it is a cost to know: a token in a URL is a token in access
  logs, in `Referer` headers, in browser history and in every proxy that logs
  paths. The copy **overwrites** an Authorization header that was already
  there and takes precedence over the access-token cookie, so a request
  carrying both is authenticated as the query token. A host that will not pay
  that either sets `ToolsOptions.DisableStream` or serves `SseManager.Serve`
  from its own route. There is still **no resume**: `Last-Event-ID` is not
  read, nothing is retained, and a reconnection resumes from *now*.
- **The tools router's skeleton and its authentication posture** (`tools.go`,
  `HTTPConfig.Tools`). The port of `createToolsRouter`'s front half
  (`tools.router.ts:117-135`) and of its two documentation routes (`:332-352`).
  It mounts **beside** `APIPrefix`, at `Tools.Path` — `/tools` by default,
  which is the reference's own `swaggerBasePath` (`:127`) — because
  `createToolsRouter` is a second Express router the host mounts where it likes,
  outside the auth router's CSRF, rate-limiter and event-context layers. It
  carries none of those here either, which is what keeps `POST <tools>/track`
  reachable by a server-to-server caller once U23 mounts it.
  **The posture is a deviation.** The reference's guard slot is
  `authMiddleware ? [authMiddleware] : []` with all four feature flags
  defaulting to `true`, and it says nothing when the slot is left empty, so a
  host that forgets the middleware publishes `track`, `notify` and `stream`
  unauthenticated. This port mounts nothing until `HTTPConfig.ToolsMounted()` —
  `Tools.Enabled`, a `Tools.AuthTools` facade, **and** a `Tools.Access`
  decision. The reference's own default is one named call: `Access:
  auth.ToolsPublic()`. `auth.ToolsProtected(mw)` is the guarded posture, and it
  refuses a nil `mw` rather than degrading to an open router. See the
  `tools-router-requires-an-explicit-guard-decision` entry in the deviation
  register for what an open tools surface costs.
- **The four feature flags**, spelled in the negative —
  `ToolsOptions.DisableTelemetry`, `DisableNotify`, `DisableStream`,
  `DisableWebhook` — so that a zero `ToolsOptions` selects what
  `createToolsRouter(tools, {})` selects: all four groups on
  (`tools.router.ts:121-124`). `ToolsOptions.Features()` resolves the negation
  once, for the router, the document and every route U23 through U25 adds.
- **The tools router's own documentation routes and its own OpenAPI generator**
  (`openapi_tools.go`): `GET <tools>/openapi.json` and `GET <tools>/docs`, both
  under `Tools.Docs` — the reference's second `swagger` / `swaggerBasePath`
  pair (`tools.router.ts:93-101`), `DocsOptions` again because it is the same
  pair of options, and a plain bool for the same reason `HTTPConfig.Docs` is.
  Neither route carries the guard, as neither carries `protect` there (`:333`,
  `:348`). `GenerateToolsOpenAPISpec` is the port of `buildOpenApiSpec`
  (`openapi.ts:1366-1637`), a second generator because the reference has a
  second one and because it describes a router mounted somewhere else entirely.
  The Swagger UI page is `SwaggerUIHandler` unchanged: the reference has one
  builder for all three of its routers, and its title — "Tools API" — is a
  quirk this port already reproduces on the auth router, where it is wrong, and
  which on this one is simply correct.
- **The shape U23 through U25 add a route into**: one `switch` in
  `(*Auth).ToolsHandler`, the way U12 left the admin surface, plus
  `auth.ToolsProtectMiddleware(cfg)` for the routes the reference spreads
  `...protect` onto and the five `Tools*Path` constants. Conformance for all
  four adapters is `adapter/internal/wiretest/tools.go`, which holds the
  document and the mount to each other in both directions; `suite.go` gained one
  line. It is deliberately **not** in that file's `conditionalRoutes` registry,
  which holds every set to `GenerateOpenAPISpec` — the auth router's document,
  whose paths are relative to `HTTPConfig.Prefix()`.
- **The `AuthTools` facade and its fan-out** (`auth_tools.go`). The port of
  `src/tools/auth-tools.ts`: one `Track` call becomes four shapes — a
  `TelemetryEvent` for the store, an `Event` for the bus, a `StreamEvent` for
  the stream and an `OutgoingWebhookEvent` for each matching subscription — in
  the source's own order, **telemetry, bus, SSE, webhooks**
  (`auth-tools.ts:216`, `:221`, `:233`, `:249`). The order is reproduced rather
  than chosen because it is observable: a bus subscriber that reads the
  telemetry store finds the record for the event it is handling only because
  the save already happened. One event id and one instant are generated per
  event and shared by every shape (`auth-tools.ts:200-201`), which is what makes
  the per-connection SSE deduplication work when an event reaches a connection
  on more than one topic.
- **The SSE frame carries the whole telemetry record**, not the tracked payload
  — the question U20 left open on purpose. The reference puts `telemetryEvent`
  on the frame (`auth-tools.ts:240`), so a client reads the payload at
  `rawData.data` and gets the correlation id, session id, IP and user agent
  beside it. The record is spelled on the wire with the reference's key names
  (`event`, `data`) rather than this package's Go field names (`EventName`,
  `Meta`), and the `Success` field, which this port's `TelemetryEvent` has and
  the reference's has not, is left zero and never sent: a tracked event is a
  thing that happened, not a thing that succeeded.
- **`EventTopics` and `StreamTopics`**, the two halves of the topic rule, which
  have to agree or a subscriber never sees an event meant for it. `EventTopics`
  is the reference's `resolveTopics` (`auth-tools.ts:353-359`): `global`, then
  `tenant:<id>`, `user:<id>` and `session:<id>` for each identifier present.
  `StreamTopics` is its stream route's server-authorised list and subset filter
  (`tools.router.ts:207-216`): `global`, `tenant:<id>`, `user:<id>`, and a
  client-requested topic outside that set is dropped rather than refused. The
  two deliberately do **not** agree about `session:<id>`, because the reference
  does not: it is published to and cannot be subscribed to through that route,
  and both halves are reproduced rather than reconciled in either direction. In
  this port the tenant topic is unreachable for a second reason until M8 —
  `Event.TenantID` is empty on everything the library publishes.
- **Failure isolation, sink by sink.** Nothing a sink does fails the call and
  nothing a sink does stops another sink, so `Track` returns no error: the
  telemetry write is awaited and its error discarded (`auth-tools.ts:218`), a
  webhook store lookup that fails is no webhooks rather than a failure
  (`:251`), each delivery is fire-and-forget with its own error discarded
  (`:266`), and a broadcast that reaches nobody is not reported in either tree.
  The one place the reference *can* fail the caller — an unguarded
  `eventBus.publish` (`:231`) — cannot here, because `EventBus.Publish` recovers
  each handler; that is U18's already-registered
  `event-handler-panic-does-not-fail-the-publisher` inherited, not a new
  difference. `AuthToolsOptions.OnError` is how a deployment buys back the
  observability the reference discards, and nil — silence — is the default.
- **`Notify`**, the other public method (`auth-tools.ts:292-342`): one payload
  to one named topic and, optionally, to the user's inbox and handset. It is the
  one broadcast in the package that does not fan out across `EventTopics`,
  because the caller names the channel. The email and SMS channels are reached
  only for a user the store returns who has the contact detail in question, the
  subject falls back to the type and then to `Notification`, and the two default
  bodies encode the same payload differently — indented for email, compact for
  SMS — because the reference passes `null, 2` to one `JSON.stringify` and not
  the other. Both transports are the ones this package already has,
  `MailerTransport` and `SMSTransport`, rather than a second copy of their
  configuration.
- **`AuthTools.Bridge`**, and the decision that it is not automatic. The
  reference's `AuthTools` is fed by a host calling `track` and by nothing else;
  this port additionally raises nineteen `identity.*` events that no `track`
  call produced, so **by default a deployment gets silence from them** and one
  call changes that. Subscribing the bus automatically was rejected mainly
  because it would deliver every *tracked* event twice — `Track` publishes at
  step 2 and then broadcasts and fires webhooks at steps 3 and 4, so a facade
  that also subscribed would hear its own publication and repeat both, with a
  second event id the deduplication cannot collapse — and breaking that loop
  inside the library means a hidden marker on `Event` that exists so one type
  can ignore another's messages. A default that POSTs account events to whatever
  URLs a store happens to hold is also the unrecoverable half of the choice, and
  U19 drew this line first and said why. `Bridge` runs the same fan-out minus
  the bus step, so a bridged event gets the same id, frame and envelope a
  tracked one does.
- **The credential half of the admin API** (`admin_credentials.go`): the eight
  routes of `admin.router.ts` that hold, mint or mask a secret, behind the same
  `AdminGuard.Protect` as the reads and the writes — `GET` and `POST
  /api/api-keys`, `DELETE /api/api-keys/{id}/revoke` and `DELETE
  /api/api-keys/{id}`, `GET` and `POST /api/webhooks`, `PATCH` and `DELETE
  /api/webhooks/{id}`. They are their own PR because their invariant is **secret
  redaction**, and reviewing a mask apart from the write that fills the field it
  hides is how a mask gets missed.
  **What reaches the wire.** The key listing is a hand-picked projection of ten
  fields — `id`, `name`, `keyPrefix`, `serviceId`, `scopes`, `allowedIps`,
  `isActive`, `expiresAt`, `createdAt`, `lastUsedAt` — on a **type that does not
  carry `keyHash` at all**, so the bcrypt hash cannot reach a response through a
  tag someone deletes or a second serialiser; the reference maps the same ten out
  of an object that does carry it (`:1266-1277`), which is the weaker form of the
  same rule. `POST /api/api-keys` answers `{rawKey, record}` and is the **only
  place the raw key exists**: the store holds its bcrypt hash, the nine-field
  `record` beside it does not repeat it, and no later route can produce it. The
  webhook listing masks the signing secret to `***` (`:1381`) where the store
  holds it in the clear, because an HMAC has to be reproducible; `POST
  /api/webhooks` masks the row it echoes the same way (`:1406`), and `PATCH`
  echoes nothing at all — a patch that does not name `secret` leaves the stored
  one untouched, and one that does writes it in the clear. Each of those is
  pinned by a conformance case asserting the secret's **bytes are absent from the
  serialised response**, not that a field is empty.
  **Two absences, two statuses**, which is what v0.8.0 split the optional API-key
  methods one-to-an-interface for: `404 {"error": "API key store not
  configured"}` when no store is configured (`:1254`) against `501 {"error":
  "IApiKeyStore.listAll is not implemented", "keys": [], "total": 0}` when one is
  and cannot enumerate (`:1259-1262`), and the same split on the webhook side per
  method (`listAll`, `add`, `update`, `remove`). `DELETE /api/api-keys/{id}` is
  the other direction of it: with no `APIKeyDeleteStore` it revokes instead and
  says so — `200 {"success": true, "note": "IApiKeyStore.delete not implemented;
  key was revoked instead"}` (`:1348-1354`) — which is only expressible because
  the absence of that one method is observable on a store whose others are
  present.
  The reference's own defaulting stays in the route, as there: `events ?? ['*']`
  and `isActive ?? true` (`:1403-1404`) — nullish and not falsy, so an explicit
  `[]` is stored as a subscription to nothing — `url` required (`:1397`), and
  `limit` clamped to 100 and defaulted to 20 on both listings with the same
  off-by-one `total` the users table has. An unparseable `expiresAt` is a key
  that does not expire rather than a refusal, because `new Date('tomorrow')` is
  an Invalid Date that compares false against every instant (`:1312`).
  Two stores reach the `Auth` for the first time: **`WithAPIKeyStore`** and
  **`WithWebhookStore`**, which are the reference's `AdminOptions.apiKeyStore`
  and `webhookStore` (`:120-131`) and which turn the console's **`apiKeys` and
  `webhooks` feature flags** on — `!!store` there (`:653-654`), so a store that
  cannot enumerate still draws its tab and answers `501` to the listing behind
  it.
  One entry joins the deviation register with these routes:
  `admin-credential-listings-are-ordered`. The reference declares no order for
  either listing and ships no implementation of either `listAll?` to have one;
  this port answers API keys **`CreatedAt` descending, `ID` ascending** and
  webhooks in **first-insertion order**, both stated on the store interfaces
  since v0.8.0 and both client-visible for the first time now. It is
  `admin-listings-are-ordered-by-id`'s argument for the two listings that entry
  deliberately left out, with one addition: a row paged past on these screens is
  a credential nobody revokes.
- **The mutating half of the admin API** (`admin_write.go`): the sixteen routes
  of `admin.router.ts` that change state, behind the same `AdminGuard.Protect`
  as the reads — `DELETE /api/users/{id}`, `POST /api/2fa-policy`,
  `PUT /api/users/{id}/metadata`, `POST /api/users/{id}/roles` and
  `DELETE /api/users/{id}/roles/{role}`, `PUT /api/settings` and
  `PATCH /api/settings/ui`, `DELETE /api/sessions/{handle}`, `POST /api/roles`
  and `DELETE /api/roles/{name}`, the four tenant writes, and the two template
  upserts. Fifteen answer `{"success": true}` and nothing else;
  `POST /api/tenants` answers the row it created and `POST /api/2fa-policy` a
  count beside the flag. The eight credential routes (API keys and webhooks) are
  a separate PR, whose invariant is secret redaction.
  `POST /api/2fa-policy` walks the whole user table in pages of 100 — `listUsers`
  until a page comes back short — and reports `updated` as the number of users
  *listed*, not of rows changed (`admin.router.ts:836-848`). It needs a
  capability this port had no seam for, so one is added:
  **`UserTwoFactorPolicyStore`**, the reference's optional
  `IUserStore.updateRequire2FA` in `store.go`'s style — a narrow interface the
  core type-asserts — with `MemoryUserStore` implementing it. That pair is what
  turns the console's **`twoFAPolicy` feature flag on**, since the reference
  gates the flag on `updateRequire2FA && listUsers` (`:649-650`); the route's own
  two `501`s are asked in that same order, so a store with neither is told about
  the write first. The listing half of its refusal is the third of the three
  distinct answers this codebase gives for one missing `listUsers` — bare, with
  no `users` and no `total` (`:832`) — and it stays distinct from the other two.
  `PUT /api/settings` and `PATCH /api/settings/ui` keep the reference's division
  of labour exactly. `MergeSettings` is a shallow spread and `ui` is one field of
  the patch, so a `PUT` carrying `ui` replaces the branding block whole and drops
  the seven fields it does not name; the `PATCH` route therefore reads the
  current settings, merges the UI sub-object **itself**, and sends the merged
  block back down (`:979-981`). Moving that merge into the store would make one
  field of the patch mean something different from every other and would be a
  different product. That route is also the only one of the sixteen whose `500`
  carries the error's own message rather than the flat `Internal server error`,
  as there (`:984-985`).
  Three reference behaviours are reproduced rather than tidied, and are called
  out because each looks like a bug: `DELETE /api/users/{id}` calls
  `deleteUser` and nothing else, so the deleted user's **sessions, roles, tenant
  memberships, metadata and linked accounts all survive the account** — the same
  codebase cascades on the user's own `DELETE /account`
  (`auth.router.ts:1597-1636`), so the omission is the console's, not an
  oversight to read past. `PUT /api/users/{id}/metadata` is a `PUT` that
  **merges**, because `IUserMetadataStore.updateMetadata` is specified as a
  shallow patch. And `POST /api/templates/mail` is an **upsert whose patch is not
  partial**: the handler rebuilds `{baseHtml, baseText, translations}` out of the
  body with all three keys present whatever it held, so a post naming only an id
  blanks the stored bodies and translations (`:1462`,
  `memory-template.store.ts:22`). All six deletes are unconditional — none looks
  the row up, none answers `404`, none reports what it did.
  The double `decodeURIComponent` U13 found on `GET /api/tenants/{id}/users` is
  on the sibling writes too, and on four more routes: the session handle, the
  role name of both role deletes, and both ids of
  `DELETE /api/tenants/{id}/users/{userId}`. The user id of
  `DELETE /api/users/{id}` and of `POST /api/users/{id}/roles` is not decoded
  twice, which is the reference's own asymmetry.
  No entry joins the deviation register with these routes.
- **The read half of the admin API** (`admin_read.go`): the fourteen `GET`s of
  `admin.router.ts`'s read surface, every one of them behind
  `AdminGuard.Protect` and none behind `ProtectShell` —
  `/api/users`, `/api/users/{id}` and its four sub-resources (`metadata`,
  `linked-accounts`, `roles`, `tenants`), `/api/actions`, `/api/settings`,
  `/api/sessions`, `/api/roles`, `/api/tenants`, `/api/tenants/{id}/users`,
  `/api/templates/mail` and `/api/templates/ui`. Each body is the reference
  handler's field for field, including the parts that are quirks:
  `GET /api/users` clamps `limit` to 100 and defaults it to 20, fetches a
  500-row batch at offset 0 when a `filter` is given and filters it in memory on
  an email-or-id substring, and reports `total` as
  `len(page) + offset + (len(page) == limit ? 1 : 0)` — a best-effort number
  whose only job is the table's "next" button and which is off by one whenever
  the last page is exactly full (`admin.router.ts:782`). Its projection is the
  reference's hand-picked eight (`id`, `email`, `role`, `isEmailVerified`,
  `isTotpEnabled`, `require2FA`, `phoneNumber`, `createdAt`); `isAdmin` is in it
  nowhere, because the reference serialises that field nowhere. The three
  answers the reference gives to one missing capability are kept distinct: `501`
  with an empty page here, the guard's `500` sentence for `'first-user'`, and
  the bare `501` of the 2FA-policy walk. `GET /api/roles` keeps the two absences
  apart the same way the reference does — `404` when no RBAC store is
  configured, `501` when one is and cannot enumerate — by asking whether it was
  given a store rather than by reading an error. `GET /api/actions` answers the
  empty registry: this port has the settings half of the inbound-webhook action
  feature and not the registry, and inventing a registration seam is the tools
  router's work. The two template listings are registered only where a
  `TemplateStore` is, as there.
  One entry joins the deviation register with these routes:
  `admin-listings-are-ordered-by-id`. v0.8.0 declared **ID ascending** as the
  normative order of the three admin listers, and that order only became
  client-visible now that something serves it — the reference's own stores page
  these routes with no `ORDER BY` at all, which makes `offset` paging
  non-deterministic and makes its `'first-user'` access policy read whichever
  row a query planner returned first. The templates and linked-accounts
  listings are *not* covered: those stay in insertion order, matching the
  reference.
- The admin console's skeleton: the access guard, its own login and logout, the
  two static asset routes and the HTML shell, mounted at `HTTPConfig.Admin.Path`
  — `/admin` by default, and a sibling of `APIPrefix` rather than a child of it,
  because the reference's admin router is a second router the host mounts on its
  own. `AdminGuard` ports `buildPolicyGuard` branch for branch: the four access
  policies (`open`, `first-user`, `is-admin-flag`, and a host predicate handed
  the user and the RBAC store), the `Authorization`-then-cookie extraction with
  the `__Host-` / `__Secure-` / bare read order, the three-way unauthenticated
  branch, the `isRoot` bootstrap override, and `first-user`'s `500` for a store
  that cannot enumerate. `POST <admin>/login` accepts a configured root user, the
  legacy `adminSecret` and the ordinary user store, in that order, and sets a
  24-hour session cookie; `POST <admin>/logout` clears it. Everything M8 mounts
  from here sits behind `AdminGuard.Protect`.
- **The reference's outbound webhook wire format** (`webhook_sender.go`,
  `WebhookSender`). The port of `src/tools/webhook-sender.ts`: one `POST` to
  `WebhookConfig.URL` carrying the serialised `OutgoingWebhookEvent` and
  `Content-Type: application/json`, `X-Webhook-Event`, `X-Webhook-Delivery`,
  `X-Webhook-Timestamp` and — only when the subscription holds a secret —
  `X-Webhook-Signature: sha256=<hex HMAC-SHA256 of the body>`
  (`webhook-sender.ts:24-33`, `:54-56`). Three details of it are reproduced
  rather than improved, because a receiver would see each one: the delivery id
  is minted *inside* the retry loop (`:27`), so it identifies an attempt and not
  an event and cannot be used to deduplicate; `X-Webhook-Timestamp` is the
  envelope's own timestamp rather than the moment of the request (`:28`), so a
  retry an hour later still names the instant the event happened; and the body
  is serialised once before the first attempt (`:20`), so every attempt carries
  identical bytes and an identical signature. The timestamp is a string in the
  exact shape `toISOString()` produces — UTC, always three fractional digits, a
  literal `Z` — which is what `OutgoingWebhookEvent.Timestamp` has said since
  v0.8.0 and what the new exported `WebhookTimestamp` produces: Go's RFC 3339
  emits as many fractional digits as the value happens to have, and a receiver
  checking a signature over the raw body would see a different string for the
  same instant. `Event.OutgoingWebhook` builds the envelope from an `Event`,
  taking `metadata` from `Event.WebhookMetadata()` rather than assembling the
  four identifiers a second time.
- **Retry, with the reference's arithmetic** (`WebhookSender.Send`). Stated in
  attempts rather than retries, because the two are off by one:
  `while (attempt <= maxRetries)` runs `WebhookConfig.Retries()+1` times, so the
  default 3 is **four** requests. A non-2xx and a transport failure are the same
  failure and both retry while attempts remain (`webhook-sender.ts:37-43`);
  between them the sender waits `WebhookConfig.RetryDelay()` doubled once per
  retry already made — with the defaults 1s, 2s, 4s — and the last attempt is
  not followed by a wait, because the reference returns out of the loop before
  the delay (`:39`, `:42`). Both defaults are resolved in the sender and not in
  the store, which is why `MaxRetries` and `RetryDelayMs` are `*int`: a stored
  `0` means "deliver once, never retry" and must not decay into four
  deliveries, and a stored negative count sends nothing at all because
  `while (attempt <= -1)` never runs. The exhaustion is silent on the wire and
  in the log, as the reference's is.
- **A pluggable deliverer** (`WebhookDeliverer`, `WebhookAttempt`,
  `HTTPWebhookDeliverer`, `WebhookDelivererFunc`). The seam that replaces the
  reference's bare `fetch` (`webhook-sender.ts:36`), and it sits *below* the
  format and *below* the policy: the sender has already built the envelope,
  signed it, minted the attempt's delivery id and decided how many attempts
  remain, so an implementation POSTs `Body` to `URL` with `Headers` and reports
  what happened. A host moving delivery onto a queue reimplements neither the
  signature, nor the retry policy, nor the envelope. `WebhookAttempt` is
  self-contained and JSON-serialisable, and deliberately carries `ConfigID` but
  never the subscription's secret. The doc comment on `WebhookDeliverer` states
  what a host owes in full — no ordering is promised or required; this package
  promises at-most-once and persists nothing, so at-least-once is the host's to
  buy by making the call durable before returning `nil`; once it returns `nil`
  this package is finished, so a queueing deliverer owns the retry policy and
  the dead-letter queue for the real request, and reproduces the reference's
  schedule from `Retries()` and `RetryDelay()` rather than from hard-coded
  numbers; and the delivery id must be resent rather than re-minted. The
  default is `HTTPWebhookDeliverer`, which is the reference's own behaviour plus
  the request timeout Go needs and the reference does without
  (`DefaultWebhookTimeout`, 10s, per-instance).
- **`WebhookEmitter`** — step 4 of the reference's `AuthTools.track`
  (`auth-tools.ts:263-281`) and exactly that step: look the subscriptions up,
  build one envelope, fan out. The lookup is synchronous on the calling
  goroutine as `track`'s is; a store failure becomes an empty result and never a
  failed publish (`.catch(() => [])`, `:265`); the envelope is built once and
  shared, so two subscriptions receive byte-identical bodies; and every delivery
  runs on its own goroutine with `context.WithoutCancel` of the caller's
  context, because the reference does not await `send` (`:280`) and a delivery
  that died when the response was written would be a retry policy that never
  retried. Failures are silent by default, as the reference's are; the optional
  `OnError` hook is how a deployment buys the observability back.
  `WebhookEmitter.Subscribe(bus)` is the one-line bridge from the event bus,
  and it is a call a host makes — **nothing in this package subscribes an
  emitter for you.** Neither tree ships such a bridge, `AuthTools` is U21, and
  the order webhooks run in relative to telemetry, the bus and SSE is one
  decision that belongs to the facade that owns all four.
- **The reference's `SseManager` protocol** (`sse.go`). `SseManager` is
  `src/tools/sse-manager.ts` ported whole: connections rather than channels, a
  set of server-chosen topics per connection, `StreamEvent` frames with `id`,
  `type`, `timestamp`, `topic`, `data`, `userId`, `tenantId` and `metadata`,
  heartbeat comments, per-connection deduplication by event id, and the
  `SseDistributor` seam for cross-instance fan-out.
  The frame is the reference's byte for byte:
  `id: <id>\n`, `event: <type>\n`, `data: <json>\n\n`. The payload object is the
  event reshaped the way `write` reshapes it (`sse-manager.ts:252`) — the key
  `data` is **absent** and the payload arrives under `rawData` — and it is
  serialised with HTML escaping off, because `JSON.stringify` escapes nothing
  and an event stream has no `<script>` to break out of. There is always exactly
  one `data:` line: the payload is JSON, and JSON never contains a raw newline.
  The keep-alive is `: heartbeat\n\n`, with the space the reference's code
  writes although its own documentation spells the comment `:heartbeat`
  (`sse-manager.ts:159` against `:47`).
  Topics are matched by exact string equality. The hierarchical scheme the
  reference documents (`global`, `tenant:{id}`, `user:{id}`, …) is a naming
  convention and nothing else — no prefix, wildcard or ancestor matching exists
  in either implementation, so a publisher that wants a parent and a child sends
  to both, which is what the deduplication is for. The server decides a
  connection's topics; no client ever names a channel.
  Deduplication is on by default and compares an event's id against the
  **previous** event sent to that connection and nothing older
  (`sse-manager.ts:214`), so it absorbs one event fanned out across several
  topics and is not a general guard against redelivery. Heartbeats default to
  30 s and `WithSseHeartbeat(0)` disables them, exactly as the reference's `0`
  does.
  **There is no resume, in this port or in the reference.** Nothing reads the
  `Last-Event-ID` header a browser sends when its `EventSource` reconnects,
  nothing retains a delivered event, and the per-connection last event id is
  only ever compared against the next event's. A reconnect resumes from *now*
  and what was raised in between is gone. The `id:` line is an identity and a
  deduplication key, not a cursor: anything building delivery across a
  reconnect on top of this is adding a guarantee, not implementing one.
  No route serves this yet — `GET <prefix>/tools/stream` arrives with the tools
  router — and no `AuthTools` facade decides the fan-out order across telemetry,
  the bus, SSE and webhooks.
- **`SseDistributor`**, the reference's `ISseDistributor`
  (`sse-distributor.interface.ts:10-25`): `Publish(ctx, topic, StreamEvent)` and
  `Subscribe(ctx, fn)`. It is what makes the design work where every connection
  lives in its own process — a Lambda Function URL, say — since in-process
  fan-out there reaches nobody. Its contract is written on the interface because
  the reference states none of it: no ordering is required; at-most-once and
  at-least-once are both safe, the latter only because an *immediate*
  redelivery is absorbed by the deduplication; and a `Publish` that errors makes
  the manager fall back to delivering to its own connections and no others
  (`sse-manager.ts:191-194`). The fact to design around is that with a
  distributor configured, `Broadcast` does **not** deliver locally: local
  connections are served only when the distributor calls the subscription back,
  so one that does not echo a publisher's own events back to it reaches every
  instance except the one that raised them.
  `NewSseManager` takes a `context.Context` and returns an error where the
  reference's constructor does neither, and both follow from this seam: the
  reference calls `subscribe` from its constructor without awaiting or catching
  the promise, so a distributor that cannot reach its bus leaves a manager that
  looks healthy and silently receives nothing from the fleet.
- **`StreamEvent`**, the reference's event type. Its JSON tags are the shape a
  *distributor* carries — `publish` takes the whole object — and not the shape
  of the SSE frame, so a TypeScript distributor and a Go one exchange the same
  bytes.

### Changed
- **BREAKING — `WebhookDispatcher` and its wire are removed.** `webhooks.go` is
  gone, and with it `WebhookDispatcher`, `NewWebhookDispatcher`,
  `(*WebhookDispatcher).Dispatch`, `WebhookEndpoint`, `WebhookPayload` and the
  `X-Signature-SHA256` header. None of it was the reference's: the endpoint
  list, the `{id, event, timestamp, data}` envelope and that header name were
  this port's own invention, written before `webhook-sender.ts` was ported, and
  v0.8.0's `WebhookStore` entry named this release as the one that would replace
  them. A deployment on the old type changes three things. **Subscriptions move
  from code into a store**: build a `WebhookStore` — `NewMemoryWebhookStore()`
  is the in-process one — and `AddWebhook` a `WebhookConfig` per endpoint
  instead of passing `WebhookEndpoint` values to a constructor. Note that an
  empty `Events` list now subscribes to **nothing**, where `WebhookEndpoint`
  read the same emptiness as every event: use `auth.WebhookEventWildcard` for
  the old behaviour. **The wiring changes shape**:
  `bus.Subscribe("*", func(e auth.Event) { dispatcher.Dispatch(ctx, e) })`
  becomes `(&auth.WebhookEmitter{Store: store}).Subscribe(bus)`. **And every
  receiver has to be updated**, because both the header and the body changed: a
  receiver reads the signature from `X-Webhook-Signature` rather than
  `X-Signature-SHA256` (`VerifyWebhookSignature` is unchanged, keeps its
  signature and now lives in `webhook_sender.go`), and it decodes an
  `OutgoingWebhookEvent` — `{event, version, timestamp, data, metadata}`, with
  `timestamp` a string and the four identifiers under `metadata` — rather than
  `WebhookPayload`'s `{id, event, timestamp, data}`. Deliveries are also no
  longer a single fire-and-forget POST: they retry, so a receiver must be
  idempotent, and it may not key that idempotency on `X-Webhook-Delivery`, which
  changes per attempt. `examples/chi-postgres` shows the whole migration.
  Nothing else in the package referenced the removed type, no route changed on
  any adapter, and no entry was added to the deviation register — this release
  removes a deviation's worth of difference rather than adding one.
- **BREAKING (API) — `SseHub`, `NewSseHub`, `SseMessage`, `ServeSSE` and the old
  `SseDistributor` are removed.** They spoke a protocol the reference does not
  have: channels instead of connections, a two-method `SseDistributor` shaped as
  `Subscribe(ctx, channel) (<-chan SseMessage, error)`, and a `:ping` keep-alive.
  Nothing in the family's clients speaks it, and keeping it beside the real
  protocol would have meant two SSE surfaces with different frames.
  A host that used them changes three things. `auth.NewSseHub()` becomes
  `auth.NewSseManager(ctx)`, which returns an error. `hub.Publish(ctx, userID,
  auth.SseMessage{Event: name, Data: data})` becomes
  `sse.Broadcast(ctx, "user:"+userID, auth.StreamEvent{Type: name, Data: data})`
  — note the channel becomes a topic, and the topic is a namespaced string
  rather than a bare id. `auth.ServeSSE(hub, channel)` becomes
  `sse.Serve(w, r, topics, auth.SseConnectionMeta{…})` called from inside the
  handler: it blocks for the life of the stream instead of returning a
  `http.HandlerFunc`, because that is what holds a connection open in Go.
  Clients change too, and this is the half that is easy to miss: the frame's
  payload is no longer the bare `Data` map. It is an object carrying the event's
  identity with the payload nested under `rawData`, so a browser doing
  `JSON.parse(e.data)` now reads `.rawData` where it used to read the object
  itself. The `id:` and `event:` lines are unchanged in meaning.
  An implementor of the old `SseDistributor` rewrites it against the new
  interface; the two have no method in common.
- **BREAKING (API) — `EventBus.Subscribe` returns a cancel function.** It is the
  port of the reference's `offEvent` (`auth-event-bus.ts:79-81`), which this bus
  had no counterpart for at all. Go functions are not comparable, so
  `Unsubscribe(name, handler)` cannot be written; the Go shape is the cancel the
  caller already holds. It arrived with the first consumer that needed it — SSE
  subscriptions are the only ones in the plan that end before the process does.
  **Existing call sites compile unchanged**, because Go permits discarding a
  return value; what breaks is code that stored `Subscribe` as a
  `func(string, func(Event))` or satisfied an interface with it.
  The cancel is idempotent, and it does not reach a dispatch already in flight:
  `Publish` copies the handler list before calling anything, exactly as
  `EventEmitter` clones its listener array before emitting, so a handler
  cancelled mid-dispatch may still be called for that event.
- **BREAKING (behaviour) — a slow SSE consumer is disconnected.** Registered as
  `sse-slow-consumer-is-disconnected`. Each connection has a bounded queue
  (`WithSseSendBuffer`, 64 frames by default) and a ten second write deadline; a
  publisher is never blocked by a reader, and a connection that overflows either
  bound is closed. The reference ignores the backpressure signal `res.write`
  returns and queues without limit, which is a Node stream behaviour rather than
  a decision and is not portable — Go's choices are to block the publisher (one
  stalled client would stall every login, since `EventBus.Publish` is
  synchronous on the request goroutine), to drop silently, or to end the
  stream. Ending it is the only one that makes the gap visible at the moment a
  client can act on it, and since neither implementation replays, a silently
  dropped frame is unrecoverable.

## [0.9.0] - 2026-09-12

The hosted UI, and it is the reference's own rather than this port's imitation
of it. All fourteen assets are vendored byte for byte — the git object names are
identical to upstream's, so the identity is by construction and not by a hash
comparison — and a drift check fails on a changed file, an added one, a removed
one, a wrong count, and on CRLF re-mangling, which gets its own message because
its fix is the `.gitattributes` entry rather than a re-vendor.

`UIHandler` serves them the way `ui.router.ts` does: the config document, the
headless short-circuit that serves assets and no HTML at all, the uploaded
assets, the SSR catch-all with its page mapping and its three fallbacks, and
static serving underneath. The injection is reproduced replacement by
replacement, including the CSS variables, the escaped site name, the logo swap
and the readiness splash.

One place this port is deliberately stricter than the reference, and it is in
the register as `ui-ssr-config-json-is-html-escaped`: the injected
`__AUTH_CONFIG__` is serialised with `encoding/json` at its defaults, so a
`</script>` inside a branding string cannot end the block. The two sinks the
reference also has and this release does not close — `customCss` and `logoUrl`,
both unescaped because escaping them changes what renders — are named in that
entry rather than left to be discovered.

The event plane is laid but not yet speaking: the `identity.*` vocabulary, the
payload fields the reference's bus carries, and a request-context carrier the
four adapters install outermost, so that a correlation id, a client address and
a user agent survive from the request to whatever publishes. Nothing publishes
yet — that is the next milestone, and it is the milestone that finally gives
`EventBus.Publish` a caller.

One note for operators reading the gin adapter: `<prefix>/ui/config` is no
longer registered as a route of its own by any adapter. It is served by
`UIHandler`, which is where the reference puts it. The document, its headers and
its CSRF behaviour are unchanged, and the conformance suite holds all four
adapters to the same answer.

### Added
- **The hosted UI is served** (`ui_pages.go`, `UIHandler`).
  `HTTPConfig.UI.Enabled` now mounts the whole of the reference's
  `ui.router.ts` at `<prefix>/ui` on all four adapters, not just its config
  route: the nine vendored HTML pages with the server-side config injection
  they expect, the static assets beside them, the uploaded logos, and headless
  mode.
  The four layers run in the reference's own order, which is behaviour rather
  than style — `/config` answers before the headless short-circuit, the
  short-circuit returns before the uploaded assets are mounted, and the SSR
  catch-all runs before the static serve, which is the only reason
  `<prefix>/ui/login` is a page and `<prefix>/ui/base.css` is a file. A `GET`
  for a path with no extension renders `<page>.html`, or — when there is no
  such file — the first of `login.html`, `index.html`, `index.csr.html` that
  exists, so no extensionless path under the mount answers `404`. A path with
  an extension is served as a file or not at all. Every other method falls
  through.
  The injection is the reference's, replacement by replacement: a `:root` block
  carrying `--primary-color` and `--input-focus` (both from `primaryColor`),
  `--secondary-color`, `--bg-color`, `--card-bg`, and `--bg-image` with `'`,
  `"` and `\` percent-encoded; `customCss` in a second `<style>`; the
  HTML-escaped `siteName` in `<title>` and in `<h1 class="site-name">`; the
  logo tag rewritten without its `hidden` class; the readiness splash; and
  `window.__AUTH_CONFIG__` before `</head>`. Pages go out as
  `text/html; charset=utf-8` with
  `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`; static files
  carry express-static's `public, max-age=0`. On an injection failure the page
  is sent unmodified, as there.
  `UIOptions.Assets` is the reference's `uiAssetsDir` and defaults to the
  vendored set; `UIOptions.Uploads` is its `uploadDir`, served under both
  `<prefix>/ui/assets/logo/` and `<prefix>/ui/assets/uploads/`, and unset — the
  default — mounts neither path rather than failing on a store that is not
  there. Both are `fs.FS`, which is the seam the `UploadStore` will supply when
  it lands in U15.
  One deviation is registered with it, `ui-ssr-config-json-is-html-escaped`.
  The reference writes `JSON.stringify(config)` straight into a `<script>`
  block, where a `</script>` inside `siteName`, `logoUrl` or `customCss` closes
  the element and everything after it is parsed as markup and runs. This port
  serialises with `encoding/json` at its defaults, which escape `<`, `>` and
  `&`, so the sequence stays inside the string. The bytes on the wire differ
  whenever the branding contains one of those three characters; the value
  `JSON.parse` yields does not, so no client can see the difference. It is the
  only entry in the register where this port is stricter than the reference.
  `customCss` into `<style>` and `logoUrl` into `<img src>` are reproduced
  unescaped, as there, and the entry records who can reach them.
  The conformance suite gains a `UIPages` group, run against all four adapters,
  asserting the classification rules on one representative per arm, the
  branding in the rendered page, headless mode, the uploaded assets and the
  CSRF cookie. It is deliberately not a `conditionalRouteSet`: a catch-all is
  not a path list, and an HTML page is not an API operation, so these paths are
  not in the generated document and the set that tracks `<prefix>/ui/config`
  against it is unchanged.
- **The reference's fourteen UI assets, vendored byte for byte**
  (`ui/upstream/assets/`, `ui_upstream.go`). The nine HTML pages, `auth.js`,
  `admin.js`, `admin.css`, `base.css` and `ui-i18n-keys.json` that
  awesome-node-auth serves from `src/ui/assets` at `cc01e997` (v1.9.0) are now
  copies rather than re-implementations — 192,107 bytes, embedded with
  `embed.FS` and reachable as `UpstreamUIAssetFS()` (an `fs.FS` rooted at the
  asset directory), `ReadUpstreamUIAsset(name)` and `UpstreamUIAssets()`, which
  returns the provenance table: upstream path, commit, size and sha256 per file.
  Until now this port served a hand-written UI written by reading the reference
  instead of copying it, and that bet had already been lost once — the header of
  `ui_test.go` is the post-mortem, listing three routes the hand-written SDK
  called that no adapter has ever mounted. A copy cannot drift from a tree it is
  byte-identical to.
  The provenance is recorded *beside* the bytes, never inside them, and that is
  a decision rather than an oversight: a "generated, do not edit" banner is
  itself bytes, so a file carrying one is no longer what the reference ships and
  every one of the fourteen would read as differing from upstream on the first
  hash. (`ui-i18n-keys.json` settles it alone — JSON has no comments, so a
  banner there would have to be a fake key every consumer would then see.) The
  bytes win; the provenance lives in `upstreamUIAssetTable`, in
  `ui/upstream/README.md`, and in the drift check's failure message, which is
  where somebody about to edit an asset in place actually ends up.
  Nothing serves these files yet and no route is mounted. `UIHandler`, the SSR
  config injection the reference's pages expect, the catch-all and headless mode
  are the next change in this milestone; no adapter was touched.
- **A drift check, run by `go test ./...`** (`TestVendoredUIAssetsHaveNotDrifted`).
  It re-hashes every embedded asset and compares it against the checked-in
  sha256 table, and it fails in five distinct ways: an asset's contents differ
  from the table; a file is embedded that the table does not list; the table
  lists a file that is not embedded; the count is no longer the stated fourteen;
  or the bytes were re-mangled to CRLF by a checkout, which gets its own message
  because its fix is a `.gitattributes` entry and not a re-vendor. The second of
  those is why the check walks the embedded filesystem instead of ranging over
  the table — a loop over the table is blind in exactly the direction that
  matters, and can never see a file that was added. Every message names the
  `git cat-file blob` line that restores the file and says plainly that the
  alternative is a deliberate re-vendor. CI already runs `go test -race ./...`,
  so this needed no workflow change and got none.
  `TestVendoredAssetsCallRoutesThatExist` extends `ui_test.go`'s
  `asset paths ⊆ GenerateOpenAPISpec paths` contract to the vendored files: all
  41 auth-route literals across the fourteen assets resolve to a documented
  path. `TestVendoredAssetsSpeakTheCurrentWire` runs the field-shape bans over
  them and they pass clean — the family's UI and this port's wire already agree
  on camelCase, which is the evidence that the `ServeAuthJS` swap below is safe
  rather than merely intended.
- **`ui/upstream/assets/** text eol=lf` in `.gitattributes`.** awesome-node-auth
  ships no `.gitattributes` and publishes these files with LF, so on a host with
  `core.autocrlf=true` an unpinned checkout rewrites all fourteen: `login.html`
  becomes 7,198 bytes hashing to `facd1ced…` where the blob the reference
  actually serves is 7,064 bytes hashing to `f22f3a3d…`. Without the pin the
  drift check fails on a tree nobody edited, and — had those bytes ever been
  normalised into the table — the repository would have pinned a version of the
  reference's UI that no upstream consumer has.
- **The `identity.*` event vocabulary, the payload it travels in, and the
  request context every event carries.** The twenty-six event names the
  reference declares (`auth-event-names.ts:5-40`) as exported string constants,
  with `EventNames()` to enumerate them in the reference's grouping and
  `IsEventName` to test membership — three downstream things need the full set
  rather than the fifteen names anything actually raises, and the reasoning is
  on `EventNames`. `Event` gains the four fields the reference's
  `AuthEventPayload` has and this port did not (`auth-event-bus.ts:6-25`):
  `SessionID`, `CorrelationID`, `IP` and `UserAgent`, each justified by a
  consumer that reads it rather than by symmetry. `Event.WebhookMetadata()`
  projects the four identifiers the reference's outgoing webhook envelope
  carries in `metadata` (`auth-tools.ts:257-262`), so that U19's envelope is
  derived from the event instead of assembled beside it — deliberately without
  `IP` and `UserAgent`, which stay inside the deployment.
- **The `identity.*` events are now published.** `EventBus.Publish` had no call
  site in this library: the bus existed, was documented, worked, and nothing had
  ever raised an event through it, so every downstream consumer of the event
  plane — webhook delivery, the SSE stream, telemetry, the tools router —
  subscribed to a bus that never spoke. Nineteen publication points close that,
  each at the point the private development line publishes and carrying the same
  `data` keys: login success (`method` one of `local`, `totp`, `magic-link`,
  `sms` — five sites, one name, as the source does it), login failure, logout,
  session rotation, registration, the two 2FA transitions, password change,
  email verification, email change, and the OAuth success and conflict. The seam
  is `Config.Events` with `WithEventBus`, beside `Config.Settings`; every
  publication goes through `EventBus.PublishContext`, so the correlation id, IP
  and user agent the request carried reach the subscriber. A deployment that
  configures no bus — the default — publishes nothing and allocates nothing,
  which `TestPublishWithoutABusAllocatesNothing` pins because it is a property
  of escape analysis rather than of the source.
  `event_publication_test.go` is the conformance test: all twenty-six of the
  development line's publication points are in one table, the nineteen this port
  can reach are exercised and their payloads pinned key for key, and the seven it
  cannot each name the surface that is missing and the milestone that will add it
  (four in the admin router, M8; three in the configurator, which has no
  counterpart here). Reachability is not an editorial field — it is checked
  against the development-line *file* each citation names, so a live site cannot
  be reclassified into silence. Eleven declared names stay unraised in both
  trees, including the ones with an obvious call site here, and a test holds them
  that way.
- **`HTTPConfig.ClientIP` — the trust-proxy seam.** The reference reads
  `req.ip || req.socket.remoteAddress`, and Express's `req.ip` is the socket
  peer under the default `trust proxy` setting and a parsed `X-Forwarded-For`
  address under any other — host configuration this port cannot see. Rather than
  pick one silently: unset, the default, resolves the socket peer with its port
  stripped, which is what both halves evaluate to under Express's own default; a
  host behind a load balancer supplies a function and its answer is used as
  given. No `X-Forwarded-For` parser ships, because an untrusted one is a
  spoofable client address in a security log and the trust configuration is the
  host's knowledge.
- **`TelemetryEvent.SessionID` and `TelemetryEvent.CorrelationID`, and
  `TelemetryFilter.SessionID`.** The reference's
  (`telemetry-store.interface.ts:18`, `:20`, `:34`), missing here, and now
  needed: the `Event` that will feed a telemetry record carries both, and a
  store that could not hold them would drop the two identifiers that make a
  record joinable. `MemoryTelemetryStore` honours the new filter.

### Changed
- **`GET <prefix>/ui/config` is mounted inside `UIHandler`** rather than as a
  route of its own. The wire is unchanged — same handler, same document, same
  `Cache-Control: no-store`, same CSRF cookie, and the conformance suite and
  the generated OpenAPI document both still track it — but no adapter registers
  the path any more; the subtree handler delegates it, which is where the
  reference has it too (`ui.router.ts:165` is a route inside the router
  `auth.router.ts:1640` mounts at `/ui`).
  Gin is what decided the shape. Its router will not hold a catch-all beside a
  static sibling: registering `<prefix>/ui/*uipath` while `<prefix>/ui/config`
  exists panics at mount time, in either registration order. Delegating from
  inside the catch-all is the one shape all four routers express, so all four
  now use it and the suite proves the four answer alike.
- **`ServeAuthJS()` now serves the reference's `auth.js`**, not this port's
  hand-written one. The 18 KB `ui/auth.js` is still in the tree and still
  embedded, because `ui_test.go`'s contract tests are written against it, but
  nothing serves it and it is no longer maintained.
  Two things changed with the bytes, and a host that drives the SDK from a page
  needs to know both. The global is different: the hand-written client exposed
  `window.AuthSDK`, the reference's exposes `window.AuthService` and
  `window.AwesomeNodeAuth` (`auth.js:219`, `auth.js:352`) and no `AuthSDK` at
  all — and it is a page runtime with `init`, `guardPage`, `guardRole` and
  `checkSession` rather than a method-per-route wrapper. And bearer delivery is
  no longer requested on the page's behalf: the hand-written client sent
  `X-Auth-Strategy: bearer` and exposed the tokens it got back, while the
  reference's client is cookie-only and never sends that header. The server is unaffected — it still honours
  `X-Auth-Strategy` from any caller (`auth.router.ts:391`), which is how the
  shipped Angular and Flutter clients ask for bearer delivery — but the served
  SDK no longer asks for it on a page's behalf. A page that relied on
  `window.AuthSDK` returning tokens must be rewritten against `AuthService` and
  send the header itself. That is the point of vendoring rather than a cost of
  it: what this port serves is now what the rest of the family serves, so a page
  written against the reference's documentation works here unchanged. The vendored
  client is otherwise a working cookie client against this port, and
  `TestVendoredAuthJSIsAWorkingCookieClient` pins the names both sides have to
  spell identically: the CSRF header, both CSRF cookie prefixes, and
  `SESSION_REVOKED`.
  No entry was added to the deviation register. Vendoring removes a difference
  from the reference rather than introducing one, and the change here is between
  two generations of this port's own SDK — which `compatibility.go` explicitly
  does not track.
- **Deliberate deviation registered:
  `event-handler-panic-does-not-fail-the-publisher`.** `EventBus`'s
  panic-recovering dispatch predates this release and was never recorded. The
  reference's `AuthEventBus` extends Node's `EventEmitter`, so a listener that
  throws propagates out of `publish`, skips every later listener and fails the
  request that published — a `500` for work that already succeeded. This bus
  recovers, logs and runs the rest. The two agree on the other four axes
  compared — publish is synchronous, ordering is registration order, the named
  channel is served before the wildcard, and both dispatch against a snapshot of
  the handler list — and that comparison is now written on `EventBus`.
  `EventBus` gains no `Unsubscribe`: the reference's `offEvent` has no
  line-for-line Go form, and the cancel-function shape that replaces it belongs
  with the first consumer that ends a subscription.
- **Deliberate deviation registered:
  `identity-events-are-raised-from-the-development-line`.** The publishers this
  release adds have no counterpart in the published reference, which raises none
  of the twenty-six names it declares; they are ported from nik2208/node-auth,
  the private line the package is cut from. A consumer comparing the two
  deployments sees events on one and silence on the other, so the asymmetry is a
  fact the register has to carry rather than a detail of the port.
- **Deliberate deviation registered:
  `session-rotated-reports-one-session-id`.** `Service.Refresh` has always
  rotated the refresh token inside the existing session rather than opening a new
  one and revoking the old, which is what the reference's `issueTokens` does. The
  difference predates this release and nothing exposed it until
  `identity.session.rotated` started carrying `data.previousSessionId`, where it
  is now visible as an id equal to the event's own `sessionId`. Rotation is still
  single-use — the stored hash is replaced — and changing the session identity
  across a refresh is a wire change to `GET <prefix>/sessions` that belongs to
  its own PR, so the behaviour is recorded rather than altered here.

### Deprecated
- **`ServeAuthJS()`**, which is now a thin wrapper over the vendored asset kept
  so that existing importers keep compiling. Set `HTTPConfig.UI.Enabled` and
  let the adapter mount `<prefix>/ui`, which serves this file — and the rest of
  the vendored set, with the config injection the reference's pages expect — at
  the path those pages load it from; or read it directly with
  `UpstreamUIAssetFS()` or `ReadUpstreamUIAsset("auth.js")`. **It will be
  removed in v1.0.0.**
- **`ServeAuthUI()` and `ServeAdminUI()`**, the two hand-written pages. Nothing
  inside the module serves them any more, and `ServeAuthUI` serves its page raw
  — no branding, no site name, no logo, no injected config — where
  `HTTPConfig.UI.Enabled` serves the reference's own login page with all four.
  `ServeAdminUI` has no replacement until the admin router lands in M8: the
  reference's admin SPA is vendored and served under `<prefix>/ui`, but it
  calls an admin API no adapter mounts yet. Both still work for a host that
  mounted them on its own mux. **They will be removed in v1.0.0**, together
  with `ui/admin.html`, `ui/auth.html`, `ui/auth.js`, the `uiFS` embed and the
  `ui_test.go` contract tests written against those three files.

## [0.8.0] - 2026-09-12

The store seams the admin surface needs, and nothing that mounts a route: the
admin router itself is the next milestone, and this one exists so that it finds
every interface it needs already designed, implemented in memory, and pinned by
tests.

Three groups. `AdminUserStore`, `SessionLister` and `RoleLister` close the gap
the parity review called the real bottleneck of the admin surface — before them
the library could reach a user only through tenant membership, so a single-tenant
deployment with no membership rows had nothing to paginate. `APIKeyStore` gains
the five methods the reference declares and this port had not ported, and a
memory implementation of all of them. `WebhookStore` arrives whole, subscriptions
included, with the inbound-webhook fields carried as data that no store may
interpret.

One breaking change, to a store interface rather than to the wire:
`APIKeyStore` now requires `FindByID`, which the reference makes mandatory too.

### Added
- **`WebhookStore`, `WebhookConfig` and `MemoryWebhookStore` — the webhook
  subscription seam.** The reference's `IWebhookStore`, `WebhookConfig` and
  `OutgoingWebhookEvent` (`webhook-store.interface.ts:4-150`) as a store seam:
  where webhook subscriptions are held, so that they stop being a list a host
  hard-codes at construction time. `WebhookStore.FindByEvent` is the one
  required method, and it is the only filter in the chain — the reference's emit
  path hands every configuration it returns straight to the sender, which
  re-checks neither `isActive` nor `events` (`auth-tools.ts:250-267`,
  `webhook-sender.ts:17-46`) — so its three rules are stated on the interface
  and implemented once, in the exported `WebhookConfig.Matches`: active
  configurations only; a non-empty `tenantID` returns both the tenant's and the
  global webhooks, an empty one the global webhooks alone; and an `events` entry
  matches literally or is `*`, an empty list matching nothing. `MemoryWebhookStore`
  returns configurations in the order they were added, and that is the normative
  order for this package — a store that cannot reproduce it says so.
  `listAll?`, `add?`, `remove?` and `update?` are `WebhookAdminStore`, and
  `findByProvider?` is `InboundWebhookStore`: narrow interfaces a caller
  type-asserts the configured store to, the way `SessionAdminStore` already
  works. `isActive`, `maxRetries` and `retryDelayMs` are pointers, because the
  reference resolves all three with `??` and a stored `0` means "deliver once,
  never retry" rather than "unset"; `Active`, `Retries` and `RetryDelay` apply
  the documented defaults in one place.
  Three things this deliberately does not do. It does not touch
  `WebhookDispatcher`: that type keeps its `X-Signature-SHA256` header and its
  own envelope until U19 (M9) replaces both, as a BREAKING change, with the
  reference's `X-Webhook-Signature` — so the two shapes coexist for now and
  nothing is wired into `Dispatch`. It mounts no route: the admin Webhooks
  screens are U14 (M8) and the tools router is M9, and no adapter changed. And
  it runs no script: `WebhookConfig` carries `provider`, `allowedActions` and
  `jsScript`, which in the reference feed a `vm` sandbox, as plain data that a
  store must round-trip and never interpret — execution lives out of process
  behind an `InboundScriptRunner` seam (U25), with an IAM role as the real
  sandbox, because a JavaScript engine in this address space would sit beside
  the signing keys. Carrying them now is the bargain `AuthCode.CodeChallenge`
  already strikes: a store written today needs no schema change when M9 arrives.
  Nothing in the library reads a `WebhookStore` yet, no wire surface changed,
  and no entry was added to the deviation register.
- **`AdminUserStore`, `SessionLister` and `RoleLister` — the store seams the
  admin surface needs.** The reference declares three optional methods for it:
  `IUserStore.listUsers` (`user-store.interface.ts:130`),
  `ISessionStore.getAllSessions` (`session-store.interface.ts:91`) and
  `IRolesPermissionsStore.getAllRoles`
  (`roles-permissions-store.interface.ts:155`). All three are now interfaces in
  `store.go`, optional in the way `SessionAdminStore` and `UserMetadataStore`
  already are — a narrow interface the core type-asserts the configured store to
  — with `Service.ListUsers`, `Service.ListAllSessions` and
  `Service.ListAllRoles` resolving them and answering `ErrFeatureNotSupported`
  when the assertion fails. That sentinel is what M8 turns into the reference's
  own `501 {error: 'IUserStore.listUsers is not implemented', users: [], total: 0}`
  (`admin.router.ts:754`, and `:1093`, `:1133` for the other two). **No routes
  are mounted by this change**; the admin router is M8. `MemoryUserStore`,
  `MemorySessionStore` and `MemoryRolesPermissionsStore` implement all three.
- **`User.IsAdmin`.** The reference's `BaseUser.isAdmin` (`user.model.ts:81-90`),
  a stored flag rather than a projection of `Role`: the admin router's
  `'is-admin-flag'` access policy reads it as `granted = user.isAdmin === true`
  (`admin.router.ts:370`) and `buildPolicyGuard` consults no role anywhere, its
  own doc routing anyone wanting role-shaped admin-ness to RBAC and a custom
  predicate instead. Absent is `false` on both sides, so a store that never
  persisted the column needs no migration. It is deliberately not projected onto
  `PublicUser`: the reference serialises it nowhere, the admin users table picks
  its keys one by one and does not pick this one (`admin.router.ts:764-773`), and
  publishing which accounts are admin is not an addition this contract wants.
- **The rest of the reference's `IApiKeyStore`, split into one mandatory
  interface and four narrow companions.** `APIKeyStore` now carries `FindByID`
  (see Changed) beside `Save`, `FindByPrefix`, `Revoke` and `UpdateLastUsed`,
  and the four methods the reference marks optional become an interface each —
  `APIKeyAdminStore` (`ListAll`), `APIKeyServiceIndexStore` (`ListByServiceID`),
  `APIKeyDeleteStore` (`Delete`) and `APIKeyAuditStore` (`LogUsage`) — which a
  caller reaches by type-asserting the configured store, the way
  `SessionAdminStore` and `UserMetadataStore` are reached. One method per
  interface is the load-bearing part, not tidiness: the reference's admin
  surface tells "no store" and "no method" apart, answering
  `404 {"error": "API key store not configured"}` for the first and
  `501 {"error": "IApiKeyStore.listAll is not implemented", "keys": [], "total": 0}`
  for the second (`admin.router.ts:1254`, `:1259-1262`), and
  `DELETE /admin/api/api-keys/:id` falls back to a revoke and says so in the
  body when `delete` alone is missing (`:1348-1354`). A single combined
  interface could not tell those absences apart. No route consumes any of this
  yet — the admin API-key screens are v0.10.0 — so nothing on the wire changes
  in this release.
- **`MemoryAPIKeyStore`**, an in-process store implementing all five of those
  interfaces, built by `NewMemoryAPIKeyStore()`. It is the executable statement
  of the listing order: `ListAll` and `ListByServiceID` return records newest
  first, `CreatedAt` descending with ties broken by `ID` ascending, and that
  order is normative for this package. The reference ships the interface and no
  implementation of it, so there was nothing to reproduce and the choice had to
  be made somewhere; making it here means a store that cannot hold to it — a
  DynamoDB table with no suitable index, say — registers its own order as a
  deviation rather than inventing one in silence. The `ID` tiebreak is what
  makes it a *total* order, without which `limit`/`offset` paging over keys that
  share a timestamp silently repeats some rows and drops others. Records are
  copied in and out, so a caller cannot reach a stored key's scopes or expiry
  through the slices and pointers it passed in or got back.
- **`APIKeyRecord.CreatedAt`**, stamped by `APIKeyService.Create` from
  `time.Now()`, which is where the reference stamps it
  (`api-key.service.ts:64`). The admin listing projects it
  (`admin.router.ts:1275`) and the create route echoes it back beside the
  once-only raw key (`:1325`), and it is the only field that can order a
  listing — `newID` mints random hex, so the IDs carry no time component and
  sorting by one is sorting by noise. It is a value and not a pointer because
  the reference declares it non-optional where `expiresAt` and `lastUsedAt` are
  both nullable. A store that drops it leaves its records sorting last.
- **`APIKeyAuditEntry` and `APIKeyAuditStore`, as a seam.** Nothing in this
  package calls `LogUsage`, and this release wires no caller. In the reference
  the caller is the API-key strategy's audit hook, which is off unless
  `ApiKeyStrategyOptions.auditLog` is set and the store implements the method
  (`api-key.strategy.ts:31`, `:213`); that switch arrives with the admin API-key
  surface in v0.10.0. The type is defined now so that a host writing a store for
  that release writes the table once. It is deliberately not wired early:
  logging every authentication attempt, the failures above all, turns an
  unauthenticated request into a write, and that belongs to the milestone that
  also ships the way to turn it off.
- **`ErrAPIKeyNotFound`**, the sentinel an API-key store answers when no record
  matches. The reference's two finders return `ApiKey | null`
  (`api-key-store.interface.ts:48`, `:54`), which a two-value Go return has no
  room for, so absence is an error here rather than a zero record with a nil
  one. `APIKeyService.Verify` collapses it, and every other store error, into
  `ErrInvalidCredentials`, so the distinction never reaches the wire.

### Changed
- **BREAKING (store interface) — `APIKeyStore` requires `FindByID`.** An
  existing implementation of the previous four-method interface stops compiling
  until it adds
  `FindByID(ctx context.Context, id string) (APIKeyRecord, error)`. The
  reference makes the method mandatory — "All methods are optional except for
  `findByPrefix` and `findById`" (`api-key-store.interface.ts:7-9`) — and
  leaving it optional here would have put an entry in the deviation register
  whose only argument was that this port shipped the interface incomplete
  first. The cost to an implementor is small: `Revoke` and `UpdateLastUsed`
  already take an id, so any store that satisfies them already has the index
  the new method needs, and v0.8.0 is the release the roadmap names as the one
  that completes `APIKeyStore`. `FindByID` is deliberately the opposite of
  `FindByPrefix` — it returns the record whatever its state, where
  `FindByPrefix` returns active keys only (`:46`) — because the admin screens
  address a key by id *after* revoking it, and a management screen that could
  not open a revoked key could not show an operator what they revoked. Nothing
  on the authentication path calls it, so `APIKeyService.Verify` is unchanged.

### Fixed
- **`MemorySessionStore.ListSessionsForUser` now returns a stable order.** It
  ranged over a map, so the device list a user got from `GET /sessions` was
  shuffled on every call. It is now `Session.ID` ascending, the same order
  `SessionLister.GetAllSessions` beside it uses. Nothing could have depended on
  the previous order, because there was not one.

## [0.7.0] - 2026-09-12

The seams a host needs and the surfaces a browser needs. The generated OpenAPI
document is finally served, together with the reference's own Swagger page;
`GET /ui/config` answers the built-in UI with the branding the settings store
holds; the four OIDC endpoints move from a host-owned mux onto the adapters,
which puts them under the conformance suite; a rate-limiter slot sits where the
reference puts its own; and a password-verifier seam lets a deployment migrate
off another provider one login at a time.

Two differences from the reference stop being undocumented: a registration
missing its credentials now answers the dev line's `400 INVALID_INPUT`, and the
session this port issues from `/register`, where the reference issues none, is
in the register as `register-issues-a-session`.

### Added
- **`HTTPConfig.RateLimiter` — the reference's rate-limiter slot.** The
  reference declares `RouterOptions.rateLimiter` (`auth.router.ts:46`) and ships
  no algorithm behind it: the slot is the whole feature. `HTTPConfig.RateLimiter`
  is that slot as a `func(http.Handler) http.Handler`, `nil` (the default)
  meaning no limiter — which is what the reference does with the option absent,
  collapsing it to an empty middleware list (`rl`, `:468`). All four adapters
  apply it to every route of the auth router, the routes the reference spreads
  `...rl` onto (`:541` onwards), and not to the JWKS document, which is
  registered above the chain and carries no limiter there (`:490`) or here. The
  one place the two lines diverge is the OAuth pair when the provider is not
  configured: the reference swaps in bare 404 stubs with no limiter on them
  (`:1361-1362`, `:1407-1408`), where this port keeps its always-mounted guarded
  handler and decides inside it, so behind a limiter at its limit those two
  requests answer `429` here and `404` there.
  The position in the chain is the load-bearing part and is the reference's:
  outermost, ahead of the CSRF middleware and ahead of the auth middleware
  (`GET /me`, `:656`), so a refusal mints no CSRF cookie, verifies no token and
  reads no store. `auth.RateLimitMiddleware(cfg)` is the composable form, a
  pass-through when the slot is empty. A new wiretest group pins all of it on
  net/http, chi, gin and echo: every documented route passes through the slot
  exactly once, a limiter answering `429` short-circuits both middlewares
  (asserted on the body, the absence of any `Set-Cookie`, and a user-store
  lookup counter that stays at zero), and a `nil` slot answers identically to a
  pass-through one on every route, and the JWKS document is still served behind
  a limiter that refuses everything it sees, which is how the route stays
  provably outside the slot. `RateLimiter` is a constructor, called once per
  route at mount time, so a limiter's counter has to be allocated outside it to
  be shared across routes the way the reference's single Express handler
  instance is. No new routes, so the OpenAPI document is unchanged. See
  README_DETAILED.md, "`HTTPConfig.RateLimiter` — the rate-limiter slot".
- **Noted, not implemented:** the family's private development line carries a
  second, separate slot on its admin router (`AdminOptions.rateLimiter`,
  `admin.router.ts:211`, collapsed the same way at `:577`) and spreads it onto
  exactly one route, `POST /users/:id/promote` (`:1030`) — its admin login
  route (`:614`) carries none. That path is relative to the admin router's own
  mount, which the host app chooses and which defaults to `/admin`
  (`admin.router.ts:190`, `openapi.ts:674`), not to `HTTPConfig.APIPrefix`.
  Those line numbers are in that private tree, not in `ReferenceRevision`, whose
  admin router carries no rate-limiter slot at all. No admin route exists in
  this port yet.
- **`Config.PasswordVerifier` and `WithPasswordVerifier` — the migration seam.**
  A deployment moving off another identity provider can now accept that
  provider's password on the first login, adopt it as a local bcrypt hash and
  stop calling the old system. `PasswordVerifier` is
  `func(ctx context.Context, user User, password string) (ok, migrated bool, err error)`
  and is consulted **only** after the stored hash has failed to verify what the
  request carried, so a user whose local hash verifies never reaches it and a
  finished migration costs nothing per login. Everything else does reach it —
  not only the imported row whose hash is empty, but every account that never
  had a password (OAuth-only, magic-link-only), which the reference refuses
  outright (`local.strategy.ts:23-25`) — so **a verifier must key on its own
  migration marker** and refuse before it touches the password it is handed or
  calls anything over the network. `ok=false` is `ErrInvalidCredentials`, the
  same value and therefore the same
  `401 {"error":"Invalid credentials","code":"INVALID_CREDENTIALS"}`
  an ordinary wrong password produces; `ok=true` with `migrated=true` hashes the
  supplied password at `Config.BcryptCost` and writes it through
  `UserPasswordStore.UpdatePassword` — the path `ResetPassword` and
  `ChangePassword` already use — before any token is issued, **overwriting
  whatever hash was stored** rather than only filling in an absent one, and
  bypassing `Config.MinPasswordLen` because the credential is inherited rather
  than chosen (an empty password is never written and behaves as
  `migrated=false`); `ok=true` with `migrated=false` logs the user in and stores
  nothing. A non-nil `err` is a
  failure to decide rather than a rejection and fails the login closed with the
  generic `500 {"error":"Internal server error"}`; so does a failed hash or a
  store that cannot persist the migration, each reported as an opaque error
  wrapped with `%v` and never `%w`, so that a store answering
  `ErrFeatureNotSupported` cannot turn one branch into a distinguishable `501`
  (`context.Canceled` and `context.DeadlineExceeded` are the exception and keep
  `%w`, since `HTTPErrorFor` maps neither and both already answer the same
  generic `500`). Every one of those failures also goes to `Config.Logger`,
  with the user id and never the password, since the wire answer names no
  branch.
  This is an **additive port extension, not parity**: the reference's login path
  verifies bcrypt directly and offers no hook of any kind
  (`local.strategy.ts:19-29` calling `password.service.ts:8-10`, reached by
  `auth.router.ts:541-544`), and its `AuthConfig` names no verifier, legacy hash
  or migration. Unset — the default — nothing is called and `POST /auth/login`
  answers exactly as it did before and exactly as the reference does. The seam
  is not in the deviation register because *configured* it still puts nothing
  new on the wire: no new status, no new code, no new body field, on this route
  or any other. No route, request body or response shape changes. See
  README_DETAILED.md, "Password verifier (migration seam)".
- **`ErrInvalidInput`, `CodeInvalidInput` and `HTTPErrInvalidInput`** — the
  sentinel, the `INVALID_INPUT` code and the catalog entry behind that refusal,
  mapped in `HTTPErrorFor` and documented on `POST /register` in the generated
  OpenAPI document alongside `INVALID_BODY`, `WEAK_PASSWORD` and `USER_EXISTS`.
- **`DevLineRevision`** — the second tree this package cites, `nik2208/node-auth`
  at `e8af923` (unreleased). Nothing in the deviation register resolves against
  it (`Deviation.Citations` is `ReferenceRevision` only, and the register test
  enforces that); it exists so a reader can tell which tree a `file:line` in a
  doc comment means, and so the one fact copied from an unreleased tree — the
  `INVALID_INPUT` refusal above — is recorded as the bet it is instead of being
  attributed to the published reference.
- **`register-issues-a-session` is now in the deviation register, provisionally.**
  This port's `POST /register` has always issued a session alongside its
  `201 {"success":true,"userId":…}` — cookies in cookie mode, top-level
  `accessToken`/`refreshToken` under `X-Auth-Strategy: bearer`, and a refresh
  session row either way — where the published reference returns that body and
  nothing else, and only mounts the route at all when the host supplies
  `options.onRegister`: its register route never reaches `sendTokens` or
  `issueTokens`, so the caller has to `POST /login` next
  (`auth.router.ts:713-730`, `:726`, `:399-406`). The difference was
  undocumented, and it is client-visible, so it is now an entry in
  `CompatibilityNotes()`. **The entry records the difference; it does not bless
  it.** A registration that authenticates bypasses whatever email verification
  gate the deployment configured — under `strict` the new account holds an access
  token `POST /login` would have refused it — which the family already tracks as
  a security-relevant defect in
  [#21](https://github.com/nik2208/awesome-go-auth/issues/21) and pins under
  protest in `awesome-lambda-auth/test/contract/cases_register_test.go`. The
  entry says so in its own text, is marked provisional, and is to be retired
  rather than reworded when #21 lands; "there is no knob" describes this release,
  not a decision that it stays that way. README.md's generated deviations section
  is regenerated from it.
- **The four OIDC endpoints are mounted by all four adapters.** An `Auth` built
  with `auth.WithIDP` already made net/http, chi, gin and echo serve the JWKS
  document; it now mounts the rest of the IdP surface beside it, at the paths
  `(*IDP).RegisterHandlers` has always used and under the configured prefix:
  `<prefix>/.well-known/openid-configuration`, `<prefix>/authorize`,
  `<prefix>/token` and `<prefix>/userinfo`. Public and ahead of every
  middleware, like the JWKS route. No shape changes: the same handlers, the
  same bodies, the same statuses — what changes is that they are inside the
  mount the wiretest conformance suite exercises, so the discovery document's
  shape, `authorize` refusing an unregistered `client_id` and an unregistered
  `redirect_uri`, `token` refusing a code nobody issued and a client nobody
  registered, and `userinfo` refusing a token nobody signed are now pinned on
  all four adapters at once (`adapter/internal/wiretest/oidc.go`). These four
  endpoints have no counterpart in the reference, which ships no OIDC
  authorization server, so nothing here is cited against it and nothing about
  their shapes is settled by it. **This grows the mounted surface by four
  routes**; a deployment that enumerates it will see them.
- **`HTTPConfig.ResourceServer` gates two of the four.** `<prefix>/authorize`
  and `<prefix>/token` are credential routes by this library's own definition —
  `POST <prefix>/authorize` reads an email, a password and a tenant off the form
  and hands them to `Service.Login`, and `POST <prefix>/token` spends the
  resulting code for this instance's HS256 session pair — so resource-server
  mode leaves them unmounted, exactly as it leaves `/login` and `/refresh`
  unmounted, and `OpenAPIInfo.OIDC` drops them from the generated document when
  `OpenAPIInfo.ResourceServer` is set alongside it. Without this a hybrid
  deployment that set the flag to unmount the credential routes and also built
  `WithIDP` would silently regain a password-accepting endpoint and a
  session-minting one. The discovery document and `<prefix>/userinfo` stay
  mounted: discovery is metadata like the JWKS document beside it, and
  `userinfo` reads a bearer token and returns a profile, which is `GET /me`'s
  shape and stays for `GET /me`'s reason. `(*IDP).RegisterHandlers` still mounts
  all four — it is handed a mux with no `HTTPConfig` behind it. See
  `OIDCMount.ResourceServerGated`.
- **`(*IDP).OIDCMounts() []OIDCMount`** and the `OIDCDiscoveryPath`,
  `OIDCAuthorizePath`, `OIDCTokenPath` and `OIDCUserInfoPath` constants — the
  one list the four adapters and `RegisterHandlers` all mount from, so an
  endpoint cannot appear on one mount and not another. Every method reaches the
  handler, which is what `RegisterHandlers`'s method-less `http.ServeMux`
  patterns have always done and what the handlers expect: `authorize` reads
  `r.Method` itself, `token` reads `grant_type` out of the form, `userinfo`
  reads the `Authorization` header.
- **`OpenAPIInfo.OIDC`** adds those four paths to the generated document, at
  the operation each drives the flow with (`GET` discovery, `GET` authorize,
  `POST` token, `GET` userinfo). It is a second flag beside
  `OpenAPIInfo.IDProvider` rather than more of it: publishing a key so that
  somebody else's resource server can verify this IdP's tokens and advertising
  an authorization server a relying party may drive are different statements,
  and a deployment that serves the OIDC endpoints on a mux of its own
  documents them where it mounted them.
- **`GET <prefix>/ui/config`** — the document the built-in UI fetches before it
  renders anything (`ui.router.ts:95-170`), mounted on all four adapters when
  `HTTPConfig.UI.Enabled` is set, as the reference mounts its whole UI router
  under `config.ui.enabled` (`auth.router.ts:1639-1648`). Public: the login page
  fetches it before a session exists, so it asks for no credential and no CSRF
  pair, and like the reference it seeds the CSRF cookie on the way past
  (`auth.router.ts:529-535`). The body carries the reference's six keys in its
  order — `apiPrefix`, `features`, `ui`, `translations`, `lang`, `headless`.
  `features` is derived from the wiring rather than configured: `magicLink`,
  `sms`, `forgotPassword` and `verifyEmail` from the delivery senders (plus, for
  `verifyEmail`, a `Config.EmailVerificationMode` other than `none`), `google`
  and `github` from the providers `WithOAuth` wired, `twoFactor` from
  `Config.TwoFactorAppName`, and `register` always true because this port always
  mounts `POST <prefix>/register` where the reference mounts it only with an
  `onRegister` hook. `ui` is the static branding with the `SettingsStore`'s `ui`
  block applied on top member by member (`:125-134`), defaulting to `#4a90d9`,
  `#6c757d` and `Awesome Node Auth`, with the five members nobody configured
  absent rather than null; `customCss` is static-only, as there. `translations`
  is the `TemplateStore` UI page `config` — the page the reference's own path
  derivation selects on this route (`:107`) — for `lang`, falling back to `en`
  and then to `{}`. `lang` is `?lang=`, then `UIOptions.DefaultLang`, then `en`.
  A store that fails answers `200` with the reference's reduced document:
  `features` collapsed to `register`, `google` and `github`, the default
  branding, no translations and `en` whatever was asked for (`:143-161`) —
  reproduced rather than fixed, because the family's clients are written against
  it (reference-issues N32), and logged through `Config.Logger` since the client
  is told nothing. Covered by the wiretest suite on all four adapters and
  described by `GenerateOpenAPISpec` under the new `OpenAPIInfo.UI`.
  See README_DETAILED.md, "Embedded UI".
- **`HTTPConfig.UI UIOptions`** — the reference's `config.ui` block
  (`auth-config.model.ts:321-381`): `Enabled`, `Headless`, `Branding`
  (`UIBranding`, with the reference's `primaryColor`, `secondaryColor`,
  `logoUrl`, `siteName`, `customLogo`, `bgColor`, `bgImage` and `cardBg`),
  `CustomCSS`, `DefaultLang`, and `Assets`/`Uploads` for the pages and uploads a
  later change serves. **`(*Auth).UIConfig(ctx, r, cfg)`** returns the document
  as a value (`UIConfig`, `UIFeatures`, `UIConfigBranding`) for a host serving
  its own UI route.
- **`GET <prefix>/openapi.json` and `GET <prefix>/docs`** — the reference's two
  documentation routes (`auth.router.ts:1652-1677`), mounted by all four
  adapters when `HTTPConfig.Docs.Enabled` is set and by none of them otherwise.
  Neither has an auth gate, as neither has one in the reference: a reader
  fetches both with no credential of any kind. Both do sit behind the CSRF
  middleware, as every reference route registered after the router-level
  auto-init (`auth.router.ts:529-538`) does — on a `GET` that only writes the
  `csrf-token` cookie to a reader who arrives without one, and rejects nothing.
  The first answers `GenerateOpenAPISpec` for that
  mount as `application/json`; the second answers the reference's Swagger UI
  page, reproduced byte for byte from `buildSwaggerUiHtml`
  (`openapi.ts:1646-1669`) including the `swagger-ui-dist@5` bundles it loads
  from the unpkg CDN, pointed at the document next door. `DocsOptions.BasePath`
  is the reference's `swaggerBasePath` (`auth.router.ts:1657`): it moves the
  description — the paths the served document writes and the URL the page
  fetches — and never the mount, which stays at `HTTPConfig.Prefix()`. Covered
  by the wiretest suite on all four adapters. See README_DETAILED.md, "OpenAPI".
- **`OpenAPIHandler(info OpenAPIInfo)` and `SwaggerUIHandler(specURL string)`** —
  the two `http.Handler`s behind those routes, exported for a host that serves
  the document from a route of its own. `(*nethttp.Adapter).OpenAPIInfo()` is
  the `OpenAPIInfo` describing that adapter's mount: the IdP flag, the JWKS path
  and the resource-server flag are read off the mount and cannot disagree with
  it, and `APIPrefix` is the documented base path — the mount prefix unless
  `DocsOptions.BasePath` moves the description. Enabling the UI route puts the
  reference's unpkg-hosted `swagger-ui-dist@5` bundle on the auth origin; see
  the deviation note before turning it on in production.
- **`OpenAPIInfo.Docs`** — adds those same two paths to the generated document.
  The adapters set it with `HTTPConfig.Docs.Enabled`, so the document and the
  mount agree in both directions; the conformance suite checks that, per
  adapter, through the new `docs` conditional route set.
- **Deviation register: `docs-routes-are-opt-in`.** The reference enables those
  two routes whenever `swagger !== false && NODE_ENV !== 'production'`, so a
  deployment that configures nothing serves them outside production. This port
  takes a plain `bool` and defaults it to off: resolving an ambient environment
  belongs to the host, and `cfg.Docs.Enabled = os.Getenv("APP_ENV") !=
  "production"` is the whole of it. The served document also lists its own two
  paths, which the reference's generator never does. Both halves are in
  `CompatibilityNotes()` and the README's generated deviations section.

### Changed
- **`POST /auth/register` refuses a missing email or password with
  `400 {"error":"Email and password are required","code":"INVALID_INPUT"}`.** The
  message and the code come from the private dev line `node-auth` (unreleased,
  the new `DevLineRevision`) and **not** from the published reference
  `awesome-node-auth@cc01e997` that `ReferenceRevision` pins: the dev line mounts
  `/register` by default and its default handler checks both fields for presence
  and throws `AuthError('Email and password are required', 'INVALID_INPUT', 400)`
  before it hashes the password or calls `userStore.create`
  (`node-auth auth.router.ts:515-525`), while the published reference mounts
  `/register` only when the host supplies `options.onRegister`
  (`auth.router.ts:713`), has no default handler and has no `INVALID_INPUT` code
  anywhere in its source. This port answered `WEAK_PASSWORD` for an empty
  password — telling a caller who sent none to choose a stronger one — and, for a
  missing address, ran the whole registration and stored a user with a blank
  email. Both now stop at the same refusal, before any store is touched. The
  check lives in `Service.Register`, so a direct library caller gets the new
  `ErrInvalidInput` sentinel and all four adapters get the wire answer through
  `HTTPErrorFor`; it runs after email normalisation, so an address that is only
  whitespace is refused here rather than stored as the empty string (the dev
  line tests the untrimmed body value and would accept it — the narrower
  reading, and it can only refuse a request the dev line would have turned into
  an account with no usable address). A password that is present but short still
  answers `WEAK_PASSWORD`, unchanged. Covered by the wiretest suite on all four
  adapters, in cookie and bearer mode.
- **`(*IDP).RegisterHandlers` is no longer needed by a host that mounts an
  adapter**, and keeps working unchanged for one that is not: it still mounts
  all six patterns — the four above, the JWKS document at `basePath +
  JWKSPath()` and the deprecated `<basePath>/jwks` alias — on the mux it is
  given. Mounting an adapter *and* calling it with the adapter's prefix is the
  host's mistake, and what that costs depends on the router. On a single
  `http.ServeMux` it now fails loudly: both registrations use the same
  method-less pattern, so `ServeMux` panics at mount time naming the two
  conflicting registration sites, the way the JWKS route already did. That
  collision is deliberate — a `"GET <path>"` pattern would not conflict, and
  would leave an endpoint split between two handlers with `GET` answered by one
  and every other method by the other. On a chi, gin or echo host the adapter
  mount and the `RegisterHandlers` mux are two different routers, so nothing
  collides and the endpoints simply end up served at two URLs. Do one or the
  other.
- **A deployment that already sets the deprecated `HTTPConfig.UIEnabled` starts
  serving `GET <prefix>/ui/config` on upgrade**, with no code change on its side.
  Until now the flag decided nothing but the shape of an emailed link
  (`HTTPConfig.UILink`); it is now the alias of `HTTPConfig.UI.Enabled`, so
  `ResolveHTTPConfig` switches the route on from it and all four adapters mount
  it. The route is public and unauthenticated, and the document names the OAuth
  providers that are wired, whether 2FA and each of the four delivery paths
  (magic link, SMS, password reset, email verification) are available, and the
  deployment's branding — colours, logo URL, site name and custom CSS. Setting
  `UI.Enabled = false` does **not** suppress it: the two fields are OR-ed, so the
  only way back to the previous behaviour is to stop setting `UIEnabled` and
  point the emailed links elsewhere. The generated OpenAPI document is not
  affected: it lists the route only under the separate `OpenAPIInfo.UI`.
- **`HTTPConfig` gained `Docs DocsOptions`.** Purely additive: a `HTTPConfig`
  built as before has `Docs.Enabled` false and mounts nothing new.

### Deprecated
- **`HTTPConfig.UIEnabled`** — use `HTTPConfig.UI.Enabled`. It is an alias, not a
  second switch: either field enables the UI, `ResolveHTTPConfig` sets both from
  either, and a deployment that only ever set `UIEnabled` keeps the emailed links
  it had and now serves the config route as well — see **Changed** above, which
  is the behaviour change that follows from it. Kept through the 0.x line.

## [0.6.0] - 2026-09-12

The consuming half of identity, and the policies the reference leaves to its
host. A resource server can now verify tokens this port did not issue: the
JWKS document is served at the well-known path on every adapter, and a JWKS
client, an RS256 verifier and a middleware consume one. OAuth gains the
provisioning policy the reference only sketches, and with it the
account-conflict story end to end, from the redirect through link-request to
link-verify. Runtime settings gain their store, so a deployment can require a
second factor without a redeploy.

### Added
- **`SettingsStore`, `AuthSettings` and `MemorySettingsStore`** — the reference's
  `ISettingsStore` (`settings-store.interface.ts:28-40`), the global switches an
  administrator flips at run time through its admin Control panel, wired with
  `WithSettingsStore(store)` (`Config.Settings`). `AuthSettings` carries the
  reference's fields under the reference's JSON names, every one optional:
  `requireEmailVerification`, `emailVerificationMode`,
  `lazyEmailVerificationGracePeriodDays`, `require2FA`, `enabledWebhookActions`
  and `ui` (`UISettings` with `primaryColor`, `secondaryColor`, `logoUrl`,
  `siteName`, `logoPath`, `bgColor`, `bgImage`, `cardBg`), so a stored document
  round-trips between this port and a node-auth deployment unchanged — including
  a *cleared* `enabledWebhookActions`, which `AuthSettings.MarshalJSON` writes as
  `[]` rather than letting `omitempty` drop the key, because an absent key merges
  as "keep" and would silently switch the old allowlist back on.
  `UpdateSettings` applies its patch as the reference's shallow spread,
  `merged = {...current, ...settings}` (`:20-24` is the JSDoc example, `:36-38`
  the interface comment; the reference ships no `ISettingsStore` implementation
  under `src/`, and the closest one beside it is
  `examples/in-memory-user-store.ts:266-268`) — a nil field keeps what is stored,
  a set field replaces it, and `ui` is one key of that spread, so
  a patch carrying it replaces the branding block whole rather than merging into
  it (which is why the reference's own admin route merges the sub-object itself
  before writing it back, `admin.router.ts:979-981`). `MergeSettings(current,
  patch)` is that rule, exported so a database-backed store applies the same one.
  The store is optional: without one nothing changes, as in the reference.
  See README_DETAILED.md, "Runtime settings".
- **`POST /auth/2fa/disable` now refuses on the stored `require2FA` too.** The
  reference's own system-wide term (`auth.router.ts:890-896`): with a settings
  store holding `require2FA: true`, the route answers
  `403 {"error":"Cannot disable 2FA: required by system policy","code":"2FA_REQUIRED"}`
  — the same body `Config.Require2FA` already produced, now reachable the way the
  reference reaches it. The per-user `User.Require2FA` refusal is checked first
  and keeps its own message, as there. A settings store that cannot answer fails
  the route closed with `500 {"error":"Internal server error"}` and no `code`,
  the status the reference produces when its `getSettings` throws
  (`handleError`, `:899-901`, `:189-195`); an unreachable policy store is not
  permission to drop a second factor. The error is logged through `Config.Logger`
  before that body goes out, since the body carries none of it — as the reference
  logs it in `handleError` (`:193`). Covered by the wiretest suite on all four
  adapters.
- **Documented: the email-verification settings are stored and deliberately not
  consulted.** `requireEmailVerification`, `emailVerificationMode` and
  `lazyEmailVerificationGracePeriodDays` written to the store change nothing
  about who may log in, because they change nothing in the reference either: no
  route that decides a login reads the store there, and its local strategy reads
  the static `config.emailVerificationMode` (`src/strategies/local/local.strategy.ts:32-35`).
  Catalogued upstream as reference-issues N36.
  `Config.EmailVerificationMode` is the knob that does decide a login here, as
  `config.emailVerificationMode` is there. No deviation entry, because there is
  no wire difference: every route answers what the reference answers for the same
  stored settings. `enabledWebhookActions` and `ui` are likewise stored and read
  by nothing here yet; the reference's only other readers of the store are
  `GET <prefix>/ui/config`, which reads `ui` for branding
  (`src/router/ui.router.ts:99`, `:126-133`), and the tools router, which reads
  `enabledWebhookActions` and swallows a store failure rather than failing closed
  (`src/router/tools.router.ts:261-262`). Neither is ported yet.
- **Deviation register: `config-require2fa-is-a-system-policy-term`.**
  `Config.Require2FA` is a third term in two decisions the reference makes with
  two — the `/2fa/disable` system-policy refusal and the login 2FA challenge —
  and the reference has no config-level `require2FA` at all
  (`auth.router.ts:880-902`, `:552`). The behaviour predates this release; this
  is the release that made that route's policy term the subject, so it is now in
  `compatibility.go` and the generated README section rather than in prose alone.
- **The JWKS document at `GET <prefix>/.well-known/jwks.json` on every adapter,
  with the reference's headers.** `auth.WithIDP(idp)` registers an `IDP` on the
  `Auth`, and that is what makes net/http, chi, gin and echo mount the route —
  public, ahead of every middleware, exactly where and under the same condition
  as the reference (`auth.router.ts:473-475`). The response carries
  `Cache-Control: public, max-age=3600` (`:502`) and an
  `Access-Control-Allow-Origin` resolved as the reference resolves it
  (`:492-500`): `*` by default, a listed `Origin` echoed back, and no such
  header at all for an unlisted one — the document is served either way, since
  CORS bounds what a browser script may read and not what the server answers.
  `IDPConfig.JWKSPath` moves the route (empty → `DefaultJWKSPath`,
  `/.well-known/jwks.json`; `NewIDP` refuses a path the routers cannot all treat
  as the same literal path — one that does not start with `/`, ends with one,
  contains `{`, `}`, `?`, `#` or `//`, or collides with a path
  `RegisterHandlers` already mounts), `IDPConfig.JWKSCORSOrigins` is the
  allowlist (nil → `*`), and `(*Auth).IDP()`, `(*Auth).JWKSHandler()`,
  `(*IDP).JWKSHandler()` and `(*IDP).JWKSPath()` are the pieces a host mounting
  it itself needs. An `IDP` built with a nil `Service` — the only order a caller
  can write, since `NewIDP` wants one and `New` is what produces it — adopts the
  `Auth`'s Service; one already bound to a different `Service` is refused with
  an error rather than silently left pointing at the other one's user store.
  `OpenAPIInfo.IDProvider` (with `OpenAPIInfo.JWKSPath`) adds the path and the
  `JWK`/`JWKS` schemas it references to the generated document — and only then,
  so a deployment with no IdP ships neither — and the wiretest harness's first
  `conditionalRouteSet`, `jwks`, holds the flag and the four mounts to each
  other in both directions, including the 404 without `WithIDP`. See
  README_DETAILED.md, "OIDC IDP".
- **A deviation entry, `jwks-cors-wildcard-string-form`.** The reference's
  `jwksCorsOrigins` is `string | string[]` and only the *string* `'*'` is the
  wildcard (`corsOrigins === '*'` on the whole value, `auth.router.ts:493`), so
  every array there is an allowlist. Go has no such union: the one-element
  `[]string{"*"}` stands in for the string form, while an entry `*` inside a
  longer slice is an ordinary allowlist entry here exactly as in the reference.
  Registered in `CompatibilityNotes()` and in README.md's generated section.
- **`IDPConfig.JWKSURL`** overrides the `jwks_uri` of the discovery document
  `RegisterHandlers` serves, for an IdP reached through a gateway whose external
  URL is not `Issuer` + the mounted path.
- **Resource-server mode: a JWKS client, an RS256 verifier and a middleware on
  all four adapters.** `ResourceServerConfig{JWKSURL, Issuer, CacheTTL,
  FetchTimeout, Client}` points a deployment at the JWKS of the instance that
  issues its tokens. `NewJWKSClient(cfg)` returns a `*JWKSClient` whose cache is
  stale-while-revalidate, transcribed from the reference's `JwksClient`
  (`jwks.service.ts:29-141`): a document inside its TTL comes from memory; a
  burst on a cold cache is one HTTP call, not one per request; a document past
  its TTL is served immediately while the refresh runs behind it; and a refresh
  that fails changes nothing, so an issuer that is briefly unreachable cannot
  take the resource server down with it. Defaults are the reference's —
  `DefaultJWKSCacheTTL` 1 hour, `DefaultJWKSFetchTimeout` 5 seconds
  (`jwks.service.ts:40-41`). `GetKey(ctx, kid)` and `Invalidate()` are the
  reference's `getKey` and `invalidateCache`; `Document(ctx)` returns the whole
  document, and `JWK.RSAPublicKey()` converts one published key back into an
  `*rsa.PublicKey` (the inverse of `NewRSAJWK`, and of `jwkToPublicKey`,
  `jwks.service.ts:199-202`). `NewJWKSClient` panics on a `JWKSURL` that is
  empty or is not an absolute http/https URL: a resource server that cannot
  reach its issuer fails at startup rather than answering 401 to every bearer
  request for the life of the process, which is how the reference refuses the
  same misconfiguration (`jwks-auth.middleware.ts:38-40`).
- **`VerifyRS256(ctx, token, client, expectedIssuer)`** is `verifyWithJwks`
  (`token.service.ts:102-141`): the `kid` header selects the key, a `kid` the
  cache does not carry invalidates it and is looked up exactly once more — so a
  key rotated inside the TTL is picked up on the first request that needs it —
  `RS256` is pinned as an allow-list rather than read from the token, `exp` and
  `nbf` are honoured with no clock tolerance, and `iss` is compared by string
  equality when `expectedIssuer` is set. Two orderings differ from the reference
  and are the new `jwks-unknown-kid-refetch-is-rate-limited` deviation: the
  `RS256` check runs *before* the key lookup, so an `alg: none` or `alg: HS256`
  token never reaches the issuer; and the rotation retry is rate-limited by
  `ResourceServerConfig.MinRefreshInterval` (`DefaultJWKSMinRefreshInterval`, 30
  seconds), so a flood of tokens naming random `kid`s costs one outbound fetch
  per interval instead of one per request. A negative `MinRefreshInterval`
  restores the reference behaviour. Every refusal of the *token* wraps
  `ErrInvalidToken` and carries the reference's own message (`Invalid token
  format`, `Token missing kid header`, `Unknown signing key`, `Invalid or
  expired token`, `Token issuer mismatch`); a failure to read the JWKS at all —
  transport, non-200, unparseable document — surfaces unwrapped and maps to
  `HTTPErrInternal`, because an issuer outage is this server's 5xx and not the
  caller's bad credential. No new sentinel was added. The claims are returned as
  the decoded payload, unchanged.
- **`ResourceServerMiddleware(a, cfg)`, on net/http, chi, gin and echo.** A
  bearer token is verified against the remote JWKS; an access-token cookie is
  verified against this instance's own HS256 secret, for the dashboard that
  hosts the resource server and may itself be logged in
  (`jwks-auth.middleware.ts:44-79`). **Neither path reads a store** — the cookie
  is checked with the reference's `verifyAccessToken`, a bare `jwt.verify`
  (`token.service.ts:143-150`), not with `Auth.Authenticate`, which would need
  the user table a resource server does not have. Two consequences follow, both
  the reference's: a cookie whose subject this instance has no record of is
  accepted, and a revoked session is accepted until its access token expires —
  `SESSION_REVOKED` is a code of the session `Middleware`, which is the one with
  a database behind it. The path is selected on the `Bearer ` prefix exactly as
  the reference selects it (case-sensitive, and an empty token after the prefix
  is a bearer request with no token, not a fallback to the cookie). No token
  at all — neither header nor cookie — is `403 {"error":"No access token
  provided"}`, code-less; every other failure is `401 {"error":"Invalid or
  expired access token","code":"INVALID_TOKEN"}`, the new `HTTPErrInvalidTokenRS`
  catalog entry. The user in context is built from the verified claims —
  `UserFromRS256Claims` fills `ID`,
  `Email`, `Role`, `LoginProvider`, `IsEmailVerified`, `IsTOTPEnabled` and
  `TenantID` from `sub`, `email`, `role`, `loginProvider`, `isEmailVerified`,
  `isTotpEnabled` and `tid`, leaves every store-only field zero, and carries the
  whole verified payload in `CustomClaims` so a scope or permission claim
  reaches the handler. `ResourceServerPrincipal` exposes the same decision for a
  framework this repository does not ship.
- **`HTTPConfig.ResourceServer`** unmounts the credential routes: with it set,
  the four adapters register none of the nineteen routes in the new
  `ResourceServerGatedRoutes()` — `/register`, `/login`, `/refresh`, `/logout`,
  the five password and email-verification routes, both email-change routes,
  both magic-link routes, both SMS routes and the four 2FA routes — so each
  answers `404`, and `OpenAPIInfo.ResourceServer` drops the same nineteen
  operations from the generated spec. What stays is `/me`, the session routes,
  `/profile`, `/add-phone`, `/account` and the OAuth and linking group — and
  those still need a local user store, so the flag is about credentials, not
  about store independence: the store-less deployment is the one that mounts
  `ResourceServerMiddleware` on its own routes. The reference gates six of the
  nineteen and leaves the rest mounted over a database it has just declared
  absent; gating all of them is the new
  `resource-server-gates-all-credential-routes` deviation. See
  README_DETAILED.md, "Resource server mode".
- **OAuth provisioning policy and the account-conflict flow.**
  `OAuthWiring.Provisioning *OAuthProvisioning` is the declarative stand-in for
  the abstract `findOrCreateUser` the reference makes every integrator write
  (`generic-oauth.strategy.ts:169-172`): `AutoCreate` gates creating an account
  for an unknown identity, `AllowedEmailDomains` restricts which addresses may
  sign in at all, `RequireVerifiedEmail` demands that the provider actually
  asserted the address, `OnEmailMatch` (`"link"`, `"conflict"`, `"reject"`)
  decides what happens when the address already belongs to an account, and
  `FieldMap` fills `firstName`, `lastName`, `phoneNumber` and `role` from the
  raw profile with `ProfileMap` expressions. `nil` means
  `DefaultOAuthProvisioning()` — create, link by address — so a deployment that
  sets nothing is unchanged; `WithOAuth` runs `OAuthProvisioning.Validate()`, so
  an unknown mode or an unknown `FieldMap` target fails at construction rather
  than at the first login. `OAuthService.HandleCallbackWithPolicy` is
  `HandleCallback` with the policy as its last argument; the old signature is
  unchanged and now delegates with the default policy.
- **The reference's account-conflict story, end to end.** Under
  `OnEmailMatch: "conflict"` a provider account asserting an address another
  account holds raises `*OAuthAccountConflictError` (which unwraps to
  `ErrOAuthAccountConflict` and carries the reference's `{email,
  providerAccountId}`), the callback stashes it under the `pending-link:` key
  the linking routes already read, and the browser gets a `302` to
  `HTTPConfig.AccountConflictLink(...)` —
  `<siteUrl><prefix>[/ui]/account-conflict?provider=<p>&code=OAUTH_ACCOUNT_CONFLICT[&email=<e>]`,
  the reference's own query (`auth.router.ts:1346-1355`). `POST /link-request`
  then resolves the identity from that stash and `POST /link-verify` completes
  the link under the stashed `providerAccountId`. Nothing wrote that stash
  before, so the flow the port already had readers for is reachable for the
  first time. `CodeOAuthAccountConflict = "OAUTH_ACCOUNT_CONFLICT"`.
- **Three provisioning refusals on the callback**, all `403` JSON, all
  unreachable without a configured policy, and all registered as deviations:
  `OAUTH_EMAIL_NOT_VERIFIED` (`HTTPErrOAuthEmailNotVerified`),
  `OAUTH_EMAIL_DOMAIN_NOT_ALLOWED` (`HTTPErrOAuthEmailDomainNotAllowed`) and
  `OAUTH_USER_NOT_PROVISIONED` (`HTTPErrOAuthUserNotProvisioned`, answered both
  by `AutoCreate: false` and by `OnEmailMatch: "reject"`).

### Changed
- **BREAKING (minor surface): `(*Auth).TwoFactorPolicy()` is now
  `TwoFactorPolicy(ctx context.Context) (bool, error)`.** It is the OR of
  `Config.Require2FA` and the stored `require2FA`, which is why it needs a
  context to read the store and an error to report the store failing. The static
  term is checked first and short-circuits, so a deployment that already requires
  the factor never pays for a store read. Go has no overloading, so the old
  zero-argument spelling could only have survived under a different name that
  nothing would call; it is dropped instead. The method is used by the adapters'
  `/2fa/disable` handlers, which are in this repository, and by nothing in the
  downstream product — checked by grep over `awesome-lambda-auth`'s 84 Go files,
  which contain no occurrence of `TwoFactorPolicy`.
- **MCP `auth_get_config` reports the effective 2FA policy as well as the
  configured one.** `require_2fa` still carries the static `Config.Require2FA`,
  which is what the field has always meant in a tool that returns configuration;
  the new `require_2fa_effective` carries what `/2fa/disable` actually enforces
  (that term OR the stored `require2FA`), and is omitted when the settings store
  cannot be read, since the route it mirrors answers `500` rather than guessing.
  MCP is out of parity scope; the change is additive.
- **The discovery document's `jwks_uri` now points at the canonical JWKS path**
  (`Issuer` + `IDPConfig.JWKSPath`) instead of `<base>/jwks`. A relying party
  that reads the document follows it automatically; one configured by hand
  against `<base>/jwks` keeps working — see below.
- **The authenticated user now sits under a context key owned by the root
  package** (`auth.ContextWithUser` / `auth.UserFromContext`), so a middleware
  written there can hand a principal to a handler an adapter mounted.
  `nethttp.UserFromContext` is unchanged for callers — same signature, same
  behaviour — and now delegates.
- **An account the OAuth callback creates is verified only when the provider
  did not say otherwise.** `IsEmailVerified` is now
  `EmailVerified == nil || *EmailVerified`: silence still means verified, which
  is what the port has always done and what most providers send, but a provider
  that positively reports `email_verified: false` is believed instead of being
  ignored. `RequireVerifiedEmail` is how a deployment refuses silence as well.

### Deprecated
- **`<base>/jwks`, the alias `(*IDP).RegisterHandlers` mounts alongside the
  canonical path.** It serves the identical bytes and headers and is kept
  through the 0.x line (upstream plan D-13); it is removed in v1.0.0. Point
  relying parties at `<prefix>/.well-known/jwks.json`, or at whatever
  `IDPConfig.JWKSPath` says. Its methods narrow as a side effect: both JWKS
  patterns are now registered `GET`-only, as the reference registers the route
  (`router.get`, `auth.router.ts:490`) and as the four adapters mount it, so
  net/http serves `HEAD` from the `GET` pattern and answers 405 to every other
  method where the alias previously answered the document to all of them.

## [0.5.0] - 2026-09-11

The claims and identity-provider milestone: custom claims can be built from
configuration (StaticClaims, UserFieldClaims, ChainClaims) or from a signed,
bounded, fail-closed claims webhook, the adapters authenticate without
calling the claims hook so a webhook fires on issuance and on /me only, and
the IdP signs with an injected key under a stable kid, publishes a proper
JWKS document, parses PEM keys and mints the reference's RS256 token pair as
a host-level API.

### Added
- **Claim builders — `StaticClaims`, `UserFieldClaims`, `ChainClaims` — and the
  synchronous `ClaimsWebhook`.** `TokenClaimsBuilder` names the type
  `Config.BuildTokenClaims` always had (an alias, so existing literals still
  satisfy it). `StaticClaims(map)` adds the same claims to every token, from a
  copy; `UserFieldClaims(map[claim]field)` copies `User` fields by their `/me`
  names (`id`, `email`, `role`, `tenantId`, `firstName`, `lastName`,
  `phoneNumber`, `isEmailVerified`, `isTotpEnabled`, `loginProvider`) and
  refuses any other field name, or a reserved session claim as the claim
  name, at construction, never at mint time;
  `ChainClaims(...)` merges builders in order, later wins, first error stops.
  `NewClaimsWebhook(url, secret)` builds a `ClaimsWebhook` whose `Build` POSTs
  `{"user": <PublicUser>}` under the family's outbound-webhook headers
  (`X-Webhook-Event: claims.build`, `X-Webhook-Delivery`, `X-Webhook-Timestamp`,
  and `X-Webhook-Signature: sha256=<hex HMAC>` when a secret is set) and expects
  `{"claims": {...}}` — 2 seconds by default, 64 KiB at most. Any other answer fails
  the mint, so a login whose endpoint is down answers `500` exactly as it does
  for any failing hook, and the answered claims cannot set the reserved session
  claims. All four are this port's own extension — the reference has only the
  in-process `buildTokenPayload` function (`auth.router.ts:378-384`) — for
  deployments whose claims are configuration (`security.jwt.extraClaims`,
  `security.jwt.claimsWebhook`) rather than code. See README_DETAILED.md,
  "Custom Claims".
- **`Service.Authenticate(ctx, accessToken)` and `Auth.Authenticate`.** `Me`
  without the custom-claim enrichment: verifies the token, runs the configured
  session check, loads the user and fills the optional stores' metadata, roles,
  permissions and tenants, but never calls `Config.BuildTokenClaims`, so
  `CustomClaims` is nil. `Me` is now `Authenticate` plus the hook.
- **IdP signing key injection, `kid`, and the RS256/JWKS building blocks
  exported.** `IDPConfig.Signer crypto.Signer` is the key every RS256 token is
  signed with and the key the JWKS document publishes: an `*rsa.PrivateKey` —
  `ParseRSAPrivateKeyPEM(pem)` reads the reference's PEM form
  (`idProvider.privateKey`, `token.service.ts:47`), PKCS#8 or PKCS#1 — or a
  KMS/HSM-backed signer, which `BuildRS256JWT(signer, kid, claims)` asks for one
  `Sign(rand, sha256Digest, crypto.SHA256)` per token. `NewIDP` and
  `BuildRS256JWT` both refuse a signer that is not RSA. `IDPConfig.KeyID` is
  the `kid` (empty → `DefaultIDPKeyID`, the reference's `provisioner-key-1`,
  `token.service.ts:78`);
  `IDPConfig.PublicKeys []JWK` are further keys published after the signer's
  for a rotation (structural: nothing signs or verifies with them);
  `IDPConfig.RefreshTokenTTL` and `IDPConfig.Logger` complete the block.
  `JWK{Kty, Use, Alg, Kid, N, E}` and `JWKS{Keys}` are the reference's document
  (`jwks.service.ts:5-16`), `NewRSAJWK(pub, kid) (JWK, error)` its
  `publicKeyToJwk` (`:168-179`; a nil key is an error, not a panic),
  `(*IDP).JWKS()` its `buildJwksDocument` (`:184-186`) followed by
  `PublicKeys`.
- **`(*IDP).IssueIdPTokenPair(ctx, user) (AuthTokens, error)`** — the
  reference's `generateIdProviderTokenPair` (`token.service.ts:73-95`): the six
  base claims with `Config.BuildTokenClaims` spread over them, the hook's
  `iat`/`exp`/`kid` dropped, `iss` only when `IDPConfig.Issuer` is set, access
  token 30 days and refresh token 90 days by default
  (`IDPConfig.AccessTokenTTL`/`RefreshTokenTTL` override), both RS256 under
  `KeyID`, no session and no `sid`. The reference's fallback to the session
  refresh lifetime (`idProvider.refreshTokenExpiry ?? config.refreshTokenExpiresIn
  ?? '90d'`, `token.service.ts:91`) is not reproduced: `IDPConfig.RefreshTokenTTL`
  never falls back to `Config.RefreshTokenTTL`, because that is always set here
  (`DefaultConfig` fills it and `validate` requires it), so honouring it would
  make the 90-day default unreachable and tie the IdP pair silently to the
  session lifetime. A host-level API as in the reference, where nothing calls it
  (reference-issues N35): `/login`, `/refresh` and the OIDC `/token` still issue
  the HS256 session pair.

### Changed
- **The adapters' `Middleware()` no longer runs `Config.BuildTokenClaims`.** All
  four (net/http, chi, gin, echo) authenticate through `Auth.Authenticate`
  instead of `Auth.Me`, so the user a protected route reads from
  `UserFromContext` carries the stores' enrichment as before but `CustomClaims`
  is nil where it used to be the hook's fresh result. The hook is a mint-time
  hook and, with a `ClaimsWebhook` behind it, a network round trip: running it
  on every request would make each protected route pay for a claim set nothing
  reads, when the claims are already inside the token the request carried.
  This is where the reference draws the line too: its `authMiddleware`
  verifies the token and hands the route the payload as `req.user`, without
  `buildTokenPayload` (`auth.middleware.ts:44-61`); only its `/me` calls
  `buildPayload` again.
  `GET /me` still runs it — exactly once per call, and now authenticates itself
  rather than sitting behind the middleware — so `customClaims` on `/me` is
  unchanged. The two other places that verified a token only to read an
  identity off it follow: `POST /link-request` with a credential (the reference
  reads `payload.sub` there without `buildTokenPayload`,
  `auth.router.ts:1502-1510`) and the IdP `userinfo` endpoint, whose body the
  hook never contributed to. Nothing changes on the wire. A host that needs the
  hook's result on its own route can call `Auth.Me` from the handler.
- **The IdP's `kid` defaults to `provisioner-key-1` instead of a random
  per-process value, and `jwks` serves `(*IDP).JWKS()`** — the same JSON shape
  as before for the signer's key, followed by `IDPConfig.PublicKeys`. Leaving
  `IDPConfig.Signer` nil still generates an ephemeral RSA-2048 key per `NewIDP`,
  and now logs the reference's warning once (`token.service.ts:52-57`) through
  `IDPConfig.Logger` or the Service's `Config.Logger`: `auth: IdP mode: no
  Signer configured — auto-generating an ephemeral RSA keypair. All tokens will
  be invalidated on restart. Set IDPConfig.Signer in production.`

### Fixed
- **The OIDC `/token` endpoint reports `expires_in` as the lifetime of the
  access token it returns.** The body carries the HS256 session access token,
  whose lifetime is `Config.AccessTokenTTL`, but `expires_in` was
  `IDPConfig.AccessTokenTTL` raw — `0` when unset, and with that field now the
  IdP pair's 30-day lifetime, a number describing no token in the response. It
  is now `Config.AccessTokenTTL` in seconds; `IDPConfig.AccessTokenTTL` governs
  only `IssueIdPTokenPair`.

## [0.4.0] - 2026-09-11

The email-flows milestone, plus the first steps of the ones after it. Links in
auth mail are now built from the request that asked for them, against a site
URL allowlist, and rendered from a template store with the reference's six
template ids and its en/it built-ins; a gateway transport speaks the
reference's mailer contract and a delivery webhook can replace mail and SMS
altogether. On the way: the session claims can no longer be overridden by a
claims hook (a security fix), loginProvider joins the payload, the TOTP
issuer is configurable with two registered deviations, OAuth providers gain
additional auth params, the GitHub email fallback and a declarative
profileMap, the IdP keeps its authorization codes in a store, and the
wiretest harness can express conditional route sets.

### Added
- **`NewGatewayMailerTransport(MailerConfig)`: a mail transport that speaks the
  reference's gateway contract.** `POST {endpoint}` with an `X-API-Key` header and
  the JSON body `{to, subject, html, text, from, fromName, provider}`, delivered on
  a `2xx` only (`mailer.service.ts:261-291`; config shape
  `auth-config.model.ts:19-36`). `MailerConfig{Endpoint, APIKey, From, FromName,
  Provider, DefaultLang}` mirrors the reference's `email.mailer` block, JSON tags
  included, so a deployment that already holds that block can decode it and hand
  it over; `Client *http.Client` is the one addition (nil → the 10-second timeout
  the other HTTP transports use). The constructor refuses an empty or
  non-absolute endpoint, and a failed send names the status and nothing else —
  the API key never appears in an error. `MailMessage.Text` (additive) carries
  the plain-text alternative; left empty, the HTML is sent as the text, as the
  reference's `sendCustom` does (`text ?? html`). No route changes.
- **`Config.SiteURLs []string` and `WithSiteURLs(urls ...string) Option`** — the
  reference's `config.email.siteUrl`, which is one string or an array of them.
  The first entry is the canonical base for emailed links (`getDefaultSiteUrl`,
  `auth.router.ts:202-206`); every entry, merged with `OAuthWiring.AllowedOrigins`
  in that order and deduplicated, is the origin allowlist a request's `Origin` or
  `Referer` is matched against (`buildAllowedOrigins`, `auth.router.ts:213-219`).
  Matching is exact, as the reference's `includes` is.
- **`(*Auth).ResolveSiteURL(r *http.Request) string`** — the reference's
  `resolveSiteUrl` (`auth.router.ts:233-246`): the allowlisted `Origin`, else the
  allowlisted origin of the `Referer`, else the default site URL. The default is
  `SiteURLs[0]`; `OAuthWiring.SiteURL` stays the override for it, and when that is
  empty `OAuthBegin`, `OAuthComplete` and `LinkRequest` now fall back to
  `SiteURLs[0]` and match against the same merged allowlist — one allowlist and
  one default for links and redirects alike, as the reference has.
- **`HTTPConfig.UIEnabled bool`** and **`(HTTPConfig).UILink(siteURL, path string) string`**
  — the reference's `buildUiLink` (`auth.router.ts:261-271`):
  `<siteURL><prefix>/ui/<path>` with the UI enabled, `<siteURL><prefix>/<path>`
  otherwise, one trailing slash stripped from the prefix and one leading slash
  from the path. **`(HTTPConfig).LinkBase(siteURL string) string`** is
  `UILink(siteURL, "")` with its trailing slash removed — the base
  `MagicLinkURL`, `PasswordResetURL`, `EmailVerificationURL` and
  `EmailChangeConfirmURL` take (`magic-link.strategy.ts:25-27`) — and `""` for an
  empty site URL, so that a mailer's static `BaseURL` still applies.
- **Per-request `LinkBase` and `Lang`** on `ForgotPasswordInput`,
  `EmailVerificationInput`, `ChangeEmailRequestInput` and `MagicLinkSendInput`,
  copied untouched onto `PasswordResetDelivery`, `EmailVerificationDelivery`,
  `EmailChangeDelivery` and `MagicLinkDelivery`. All four adapters fill them from
  the request — `LinkBase` is `cfg.LinkBase(auth.ResolveSiteURL(r))`, `Lang` is
  the `emailLang` body field, which was decoded and dropped before — so a
  deployment serving several front ends mails each one a link back to itself.
  `POST /magic-link/send` now reads `emailLang` in both modes, as the reference
  does (`auth.router.ts:1080`). `LinkTokenDelivery.EmailLang` is unchanged.
- **The ready-made mailers honour the delivery over their static configuration.**
  A non-empty `LinkBase` wins over `BaseURL`; a `Lang` of `it` or `en` wins over
  `Locale` and anything else defers to it (`resolveLang`,
  `mailer.service.ts:255-259`). With no `SiteURLs` configured a delivery carries
  no base, so an existing deployment keeps the links and the language it had.
- `GenerateOpenAPISpec` documents `emailLang` on `POST /magic-link/send` and
  describes what it does on all four routes. No route was added.
- **`loginProvider` on every token and on `GET /me`.** `User.LoginProvider`
  records the provider that created the account: `OAuthService.HandleCallback`
  sets it to the provider's name on the users it creates, and a password
  registration leaves it empty. It reaches the wire as the `loginProvider`
  claim on access, refresh and temp tokens and as the `loginProvider` field of
  `/me`, always present and `"local"` when nothing recorded one — the
  reference's `user.loginProvider ?? 'local'` (`auth.router.ts:379`), which
  its `/me` carries unconditionally. `LoginProviderLocal` names the default.
  The field is additive: a host store that never persists it keeps answering
  `"local"`, and `MemoryUserStore` stores it with the rest of the row.
- **`DeliveryWebhook`: one HTTP sender for every delivery seam.**
  `NewDeliveryWebhook(url, secret)` returns a value whose `SendMagicLink`,
  `SendPasswordReset`, `SendEmailVerification`, `SendEmailChange` and
  `SendSMSCode` methods have the five sender signatures, so a deployment whose
  transport is neither mail nor SMS — or is not reachable from this process —
  wires the one value to `WithMagicLinkSender(hook.SendMagicLink)` and the rest.
  It is what the consumer's `email.deliveryWebhook.url` knob points at. Each
  delivery is `POST`ed once as
  `{"kind": "<magic-link|password-reset|email-verification|email-change|sms-code>",
  "delivery": {…camelCase…}}` with the family's outbound-webhook headers —
  `X-Webhook-Event: delivery.<kind>`, `X-Webhook-Delivery` (a fresh UUID),
  `X-Webhook-Timestamp` (ISO 8601) — and, when a secret is set,
  `X-Webhook-Signature: sha256=<hex HMAC-SHA256 of the body>`, which
  `VerifyWebhookSignature` already checks (`src/tools/webhook-sender.ts:24-33,
  54-56`). A non-2xx answer, a transport failure or the timeout (5 s by default,
  `Timeout` to change it, `Client` to supply your own) is an error, which the
  route it is wired to handles as it already does; the error names the kind, the
  status and the recipient's domain, never the token, the code, the full address
  or the secret. **The body shape is this port's own**: the reference's send
  callbacks never cross HTTP, so there is no wire to reproduce, and
  README_DETAILED.md "Delivery webhook" documents it as such. The five delivery
  structs gained camelCase JSON tags for it (additive; nothing serialised them
  before), and `DeliveryKind*` / `DeliveryWebhookRequest` name the vocabulary for
  a receiver written in Go.
- **`AuthCodeStore` — the OIDC IdP's authorization codes are now a store
  seam.** `AuthCodeStore{SaveCode, ConsumeCode}` persists codes between
  `/authorize` and `/token`; `ConsumeCode` is single-use and treats an expired
  record as absent, answering `ErrInvalidCode` (reused: the sentinel already
  means "unknown, consumed or expired code" and `/token` writes its own
  `invalid_grant`, so no new mapping was needed). `MemoryAuthCodeStore` /
  `NewMemoryAuthCodeStore()` is the in-process implementation. `IDPConfig.Codes`
  selects the store (nil keeps today's in-process behaviour) and
  `IDPConfig.CodeTTL` replaces the hardcoded five minutes (zero keeps it). The
  `AuthCode` record carries `RedirectURI`, `Scope`, `CodeChallenge` and
  `CodeChallengeMethod` as data so a store written now needs no schema change
  when PKCE verification lands; nothing checks them yet.
- **Codes are stored hashed.** The client still receives the 24-byte random
  code; the store is keyed by its SHA-256 (`hashToken`), so a dump of the
  backing table cannot be redeemed at `/token`, the same rule refresh, reset
  and magic-link tokens already follow.
- **`idp_test.go`.** The IdP had no tests. The store is covered for
  save/consume-once, expiry and 32 concurrent consumers under `-race`; the
  endpoints are walked end to end over `httptest` (`/authorize` → `/token` →
  `/userinfo`, replay refused) through an injected `AuthCodeStore`.
- **`OAuthProvider.AdditionalAuthParams map[string]string`** — the reference's
  `additionalAuthParams` (`generic-oauth.strategy.ts:63`): every entry is added
  to the authorization URL's query. Precedence is the reference's spread order
  (`:113-120`): an entry overrides `client_id`, `redirect_uri`, `response_type`
  and `scope`, and `state` overrides an entry; the PKCE pair this port adds is
  written after the entries too, so no configuration can weaken the code
  binding. `GoogleProvider` pre-populates `access_type=offline`, the one extra
  parameter the reference's Google strategy sends (`google.strategy.ts:29`) —
  it sends no `prompt`.
- **`OAuthUserInfo.EmailVerified *bool`** — the reference profile's
  `emailVerified?` (`generic-oauth.strategy.ts:157`, `google.strategy.ts:58`),
  read from the userinfo's `email_verified` boolean; `nil` when the provider
  said nothing. `HandleCallback` does not read it yet: an account the callback
  creates is verified exactly as before.
- **GitHub email fallback.** When GitHub's `/user` answers without an email —
  an account whose address is private — the `github` provider now fetches
  `/user/emails` with `Authorization: token <access_token>` and
  `Accept: application/vnd.github.v3+json`, picks the entry that is both
  `primary` and `verified`, else the first one, and reports its `verified`
  flag as `EmailVerified` (`github.strategy.ts:54-68`). A failing call leaves
  the email empty rather than failing the exchange, as the reference's
  `emailRes.ok` gate does. **`OAuthProvider.GitHubEmailsURL`** overrides the
  endpoint (empty means `UserInfoURL + "/emails"`); `GitHubProvider` sets it to
  `https://api.github.com/user/emails`.
- **`Config.TwoFactorAppName string` and `WithTwoFactorAppName(name string) Option`**
  — the reference's `twoFactor.appName` (`auth-config.model.ts:272-274`, read
  at `auth.router.ts:830`): the issuer an authenticator app files a TOTP
  enrolment under. `POST /2fa/setup` carries it in `otpauthUrl` twice, as the
  label prefix and as the `issuer` parameter. Left empty, the URI keeps
  carrying `Config.Issuer`, as it did before the field existed, so enrolments
  made before and after this release sit under the same name; the reference's
  fallback is the literal `'awesome-node-auth'`, and that difference is
  registered as the deviation `totp-issuer-defaults-to-config-issuer`.
- **`TOTPAlgorithm`, `TOTPDigits`, `TOTPPeriod`, `TOTPSkew`** — the TOTP
  parameters as exported constants (`"SHA1"`, `6`, `30 * time.Second`, `1`),
  read by both the provisioning URI and the verifier so that what an app is
  told at enrolment cannot drift from what a code is later checked against.
  The first three are the reference's otplib defaults, not knobs
  (`totp.strategy.ts:5-8` constructs `TOTP` with only the crypto and base32
  plugins). `TOTPSkew` is this port's existing ±1-step tolerance; otplib's
  `epochTolerance` defaults to `0`, so the reference accepts the current step
  only. No behaviour changed; the values were already these.
- **The deviation `totp-accepts-one-step-of-skew` is registered.**
  `POST /2fa/verify-setup` and `POST /2fa/verify` accept a code from the step
  either side of the current one (`TOTPSkew = 1`); the reference accepts the
  current step only, because `totp.strategy.ts:22-25` calls otplib's `verify`
  with nothing but the secret and `@otplib/totp` 13.4.0 defaults
  `epochTolerance` to `0`. The behaviour is unchanged — it is now recorded in
  `CompatibilityNotes()` and the README's deviations section. There is no knob
  to narrow the window to the reference's and none is planned.
- **`OAuthProvider.MapProfile func(raw map[string]any) (OAuthUserInfo, error)`**
  — the reference's `mapProfile` hook (`generic-oauth.strategy.ts:71-77`): when
  set, it is the profile `ExchangeCode` returns for that provider, in place of
  the default mapping (`:151-153`) — the whole mapping, the `github` preset's
  `/user/emails` fallback included. The service fills `Provider`, and `Raw`
  when the hook left it nil; a hook error fails the exchange on the existing
  profile-failed path (401 `OAUTH_PROFILE_FAILED` on the callback).
- **`OAuthProvider.ProfileMap map[string]string` and
  `CompileProfileMap(map[string]string)`** — the declarative form of the hook
  for a provider loaded from configuration: the keys `id`, `email`,
  `emailVerified`, `name` and `picture` (`id` required, any other key an
  error) mapped to expressions in a grammar that is this port's own — `$.a.b`
  and `$.a[0]` paths, `??` fallback chains and a double-quoted literal as the
  final fallback — e.g. `"$.mail ?? $.userPrincipalName"` for Microsoft Graph
  or `"$.data.user.id"` for a wrapped document. Evaluation follows
  JavaScript's `??`: the first path resolving to a value that is neither
  missing nor `null` wins; a string is taken as is, a number is rendered as
  `String()` renders it (an integer-valued id has no decimal point) and a
  boolean as `true`/`false`. An object or array value, an `emailVerified`
  that is not a boolean or `"true"`/`"false"`, and an `id` that resolves to
  nothing or to the empty string are evaluation errors on the profile-failed
  path. Anything outside the grammar — `$` alone, single quotes, wildcards,
  filters, function calls — is a compile error naming the expression.
  `MapProfile` wins when both are set. `CompileProfileMap` is the compiler,
  exported so a deployment can validate a map before it wires anything.
- **`NewOAuthServiceWithConfig(providers ...OAuthProvider) (*OAuthService, error)`**
  — `NewOAuthService` with every `ProfileMap` validated, so a deployment fails
  at start-up rather than at the first login; the errors name each broken
  provider and expression. `NewOAuthService` keeps its signature and never
  panics: a map that does not compile is recorded against its provider, whose
  exchanges then return that error before the token endpoint is contacted
  (500 on the callback — a configuration error, not a client one) while the
  other providers keep working. No route changes.
- **Template store seam: `TemplateStore`, `MemoryTemplateStore`,
  `WithTemplateStore(TemplateStore) Option` and `Config.Templates`** — the
  reference's `ITemplateStore` (`template-store.interface.ts:13-43`) and its
  `MemoryTemplateStore` (`memory-template.store.ts`), `config.templateStore`
  (`auth-config.model.ts:400`). `MailTemplate{ID, BaseHTML, BaseText,
  Translations}` and `UITranslation{Page, Translations}` carry the reference's
  JSON keys (`id, baseHtml, baseText, translations`; `page, translations`).
  `UpdateMailTemplate(ctx, id, MailTemplatePatch)` upserts from `{id, "", "", {}}`
  and spreads the patch on top — a nil field keeps the stored one, a supplied
  `Translations` replaces the whole map (`memory-template.store.ts:16-22`);
  `UpdateUITranslations` sets a page wholesale (`:33-35`); both return what is
  stored. Lists come back in insertion order. The UI half is stored now and
  read by the UI router when it lands. No route was added.
- **The reference's six template ids and their built-ins.**
  `TemplatePasswordReset` (`password-reset`), `TemplateMagicLink`,
  `TemplateWelcome`, `TemplateVerifyEmail`, `TemplateEmailChanged` and
  `TemplateInvitation` (`mailer.service.ts:186-211`), each with the reference's
  en and it subject, HTML and text transcribed verbatim (`:19-127`, invitation
  `:211-225`). `(*MailTemplater).Register(locale, id, subject, html, text)`
  replaces the unexported `addTemplate`; `(*MailTemplater).RenderMail(ctx,
  locale, id, data) (MailRendered{Subject, HTML, Text}, error)` is the
  reference's `render` (`:149-181`): a stored template is used only when both
  `baseHtml` and `baseText` are non-empty (`:158`), its translations are those
  for the language, else `en`, else none (`:159`), `{{T.key}}` becomes the
  translation or `[key]` (`:163`), then `{{key}}` becomes the data value or
  `[key]` (`:165-168`), and the subject is `translations.subject` or the
  built-in one (`:172`). Values are substituted raw, HTML included, as the
  reference substitutes them (`:167`). The data keys are the reference's per
  id — `link`, `token`; `newEmail`; `loginUrl`, `tempPassword` — and this
  port's own (`appName`, `name`, `code`, `oldEmail`) only when set, so a stored
  template sees the keys it sees in the reference; see `MailTemplateData`,
  which gains `NewEmail` and `OldEmail`. `MailTemplater.Store` names a store; a
  templater whose `Store` is nil finds `Config.Templates` inside a service call.
  `Render(locale, id, data) (subject, body, err)` keeps its signature and
  returns the subject and HTML. The `welcome` id has no sender in this port:
  the reference mails it from `POST /register` (`auth.router.ts:719-724`),
  which this port's register route does not do yet — it renders through
  `RenderMail` only.
- **`Config.SendEmailChanged EmailChangedSender`, `WithEmailChangedSender`,
  `EmailChangedDelivery{UserID, TenantID, OldEmail, NewEmail, Lang}` and
  `NewEmailChangedMailer(transport, appName)`** — the reference's
  `config.email.sendEmailChanged` (`auth-config.model.ts:252-257`): the notice
  `POST /change-email/confirm` mails to the OLD address once the change is
  applied (`auth.router.ts:1056-1066`). `Service.ConfirmEmailChange` fires it
  after the address has moved and the token is cleared; a failing sender is the
  reference's generic 500 with the change already committed — its call sits
  inside the route's `try` (`:1068-1069`) — and a nil sender is silence. The
  route passes no language, as the reference passes none;
  `ConfirmEmailChangeInput.Lang` exists for a caller driving the service
  directly. The wiretest suite records the notice on all four adapters.
- **The ready-made mailers send the text alternative.** `MagicLinkMailer`,
  `PasswordResetMailer`, `EmailVerificationMailer`, `EmailChangeMailer` and the
  new `EmailChangedMailer` fill `MailMessage.Text` with the rendered text body,
  so the gateway payload's `text` is the reference's text template rather than
  a copy of the HTML. Under the deprecated `HTTPMailerTransport` this adds a
  `Text` key to what these mailers send; a caller building its own
  `MailMessage` is unchanged.

### Changed
- **Tests — the wiretest OpenAPI check can express conditional route sets.**
  `documentedRoutes` stays the unconditional base; a `conditionalRouteSet`
  registered in `conditionalRoutes` names the configuration that mounts extra
  routes and the `OpenAPIInfo` flag that documents them, and is checked
  configured (spec and mount agree on base ∪ set), unconfigured (its routes
  answer 404/405) and by name in every failure. The registry is empty until the
  first conditional surface (JWKS, docs, UI, admin, tools) lands.
- **Docs — the README parity snapshot now reflects the shipped surface.** It
  claimed every capability as implemented, including an admin router that does
  not exist; each row now says what is mounted, what is only a building block,
  what is absent, and the milestone release that closes the gap.
- **The IdP no longer keeps authorization codes in a process-local map.**
  `/authorize` saves through `IDPConfig.Codes` and `/token` consumes through
  it; the `sync.Map` is gone. A deployment where the two requests can land on
  different processes — serverless, or more than one instance — must supply a
  shared store or every code minted by a sibling process is `invalid_grant`.
  Single-process callers that never set `Codes` see no change.
- **`/token` binds the code to the client redeeming it.** A code issued to one
  `client_id` redeemed with another client's credentials is now
  `invalid_grant` and the attempt consumes the code (RFC 6749 §4.1.3). The map
  never checked this.
- **Default OAuth subject id is `id`, then `sub`.** The generic userinfo
  mapping probed `sub` → `id` → `user_id`; it now follows the reference's
  `String(raw.id ?? raw.sub ?? '')` (`generic-oauth.strategy.ts:155`) and
  stringifies a numeric `id`. `user_id` stays as this port's extra last
  resort so a provider registered against an earlier version keeps resolving;
  it only widens what is accepted. A profile carrying both `id` and `sub` with
  different values — rare, since OIDC providers send `sub` alone — now links by
  `id`. The `github` mapping prefers `name` and falls back to `login`
  (`github.strategy.ts:69`); it used the login unconditionally.
- **The `otpauthUrl` label is `issuer:account`, as the reference emits it.**
  `POST /2fa/setup` used to label the URI with the bare account
  (`otpauth://totp/user%40example.com?…`); it is now
  `otpauth://totp/<issuer>:user%40example.com?…`, which is what the
  reference's `totp.toURI` (`totp.strategy.ts:17`) has produced all along:
  `@otplib/uri` 13.4.0 (what the reference's package-lock.json pins for `otplib ^13.3.0`) builds the label
  as `${issuer}:${label}` whenever an issuer is given and escapes each
  colon-separated piece with `encodeURIComponent`. Query values are escaped the
  same way — a space in the app name is `%20`, never the `+` of form encoding.
  Authenticator apps read both forms identically; the `secret` is unchanged and
  existing enrolments are unaffected. `algorithm`, `digits` and `period` stay
  spelled out, which otplib omits at its defaults — see `totpProvisioningURI`.
- **The built-in mail templates are the reference's now**
  (`mailer.service.ts:19-127`). Subjects lose the `<appName> - ` prefix and
  read `Reset your password`, `Your magic sign-in link`, `Verify your email
  address` and their Italian counterparts; the bodies are the reference's
  paragraphs, greeting nobody, with the link written out in full and a text
  alternative beside the HTML. `EmailChangeMailer` mails the verify-email
  template under the change-email confirmation link, which is what the
  reference's `/change-email/request` sends (`auth.router.ts:1027-1032`). A
  deployment that wants its previous wording registers it with
  `(*MailTemplater).Register` or stores an override. The wire is untouched:
  only mail bodies differ.
- **`MailTemplater` carries a mutex now**, which is what makes `Register`,
  `RenderMail` and `Render` safe to call concurrently. Use it through the
  pointer `NewMailTemplater` returns, never by value: a copy trips `go vet`'s
  copylocks check.

### Deprecated
- **`HTTPMailerTransport` and `NewHTTPMailerTransport`.** They POST `MailMessage`
  as PascalCase JSON under an `X-Mailer-Secret` header, a request of this port's
  own that no gateway built for the reference accepts. Behaviour is unchanged for
  the gateways built against it since 0.3.0 — `MailMessage.Text` is `omitempty`
  there, so a caller that never sets it sends the same bytes as before. Use
  `NewGatewayMailerTransport` for new deployments; removal is scheduled for
  v1.0.0.
- **The template ids `reset_password`, `magic_link`, `verify_email` and
  `email_change`.** They are aliases — the first three of
  `TemplatePasswordReset`, `TemplateMagicLink` and `TemplateVerifyEmail`;
  `email_change` of `TemplateVerifyEmail` too, since the reference has no
  separate template for that mail. `Render`, `RenderMail` and `Register` accept
  them unchanged, and a store is asked for the id they alias; removal is
  scheduled for v1.0.0.

### Fixed
- **Security — `Config.BuildTokenClaims` can no longer override the session
  claims.** The hook's result was merged over the whole payload, so a custom
  claim named `sid`, `tid`, `jti`, `typ`, `iss`, `iat` or `exp` replaced the
  session binding, tenant scope, token id, type, issuer or lifetime of every
  token minted — and a hook returning `typ: "access"` turned the 2FA step-up
  `tempToken` into a full session credential, reopening the five-minute bypass
  the typed temp token exists to close. Those seven claims are now written
  after the merge, on access, refresh and temp tokens alike. The hook still
  overrides the six base claims (`sub`, `email`, `role`, `loginProvider`,
  `isEmailVerified`, `isTotpEnabled`), which is the reference's own semantics:
  it spreads `buildTokenPayload(user)` over exactly those, assigns `sid`
  afterwards and strips `iat`/`exp` before signing (`auth.router.ts:378-384`,
  `:433`, `token.service.ts:19`).

## [0.3.1] - 2026-09-11

A one-line patch for the shipped clients, cut so that consumers can pin a tag
instead of the pseudo-version they had to use for it.

### Fixed
- **`GET /me` carries `sub` alongside `id`, plus `role` when set.** Both
  official clients cast `sub` non-nullably (Flutter `json['sub'] as String`,
  Angular `sub: string`), so a `/me` body without it crashed the Flutter app on
  a Dart `TypeError` instead of showing a logged-out state. `id` shipped in
  0.2.0 and both clients read it as optional, so emitting both breaks nobody.
  The new test is written against the clients' casts rather than the
  reference's field list. (#46)

## [0.3.0] - 2026-08-15

Makes the 0.2.0 surface actually usable end to end. Two things were missing
rather than wrong: a password login against a 2FA account was a dead end, and
every route that mints a credential to mail or text stored it and answered
success without sending anything. Both are closed, so a client can now complete
a second factor and a deployment can deliver what it issues.

It also adds the deviation register (`CompatibilityNotes()`), whose README
section is generated from it, so a deliberate difference from the reference
cannot quietly stop being documented. Writing it surfaced five differences
nobody had recorded and removed one that turned out not to be a difference at
all.

### Changed
- **BREAKING — `POST /auth/magic-link/send` and `POST /auth/sms/send` require a
  configured sender.** Without one they answer
  `500 {"error": "Email not configured", "code": "EMAIL_NOT_CONFIGURED"}` and
  `500 {"error": "SMS is not configured", "code": "SMS_NOT_CONFIGURED"}` and store
  nothing, matching the reference. Previously they answered
  `200 {"success": true}` having minted and stored a credential that nothing could
  deliver. `Config.validate()` still does not ask for a sender, so a deployment
  that never calls these routes is unaffected. The two checks sit where the
  reference puts them, which is not the same place: `/sms/send` refuses at the top
  of the route, before the body is read, so an unconfigured deployment no longer
  answers `200` to an unknown address; `/magic-link/send` refuses inside the
  service before the address lookup, so the 500 outranks the anti-enumeration
  silence there too, but a bad `tempToken` in `mode: "2fa"` still gets its `401`
  first. A sender that fails leaves the stored credential in place and answers the
  reference's generic code-less `500`.
- **`GenerateOpenAPISpec` now describes the routes that exist.** It had drifted a
  major version behind: it documented `/auth/totp/setup`, `/auth/sessions`,
  `/auth/forgot-password` and `/auth/reset-password` in shapes no adapter ever
  served (`{"user": …, "tokens": …}`, `204`s, snake_case fields), while omitting
  most of the surface 0.2.0 actually mounts. It now covers every mounted operation
  with the current envelope, the real error catalog entries per route, the
  `X-Auth-Strategy` and `X-CSRF-Token` headers, and both the bearer and cookie
  security schemes.
- **The `examples/` programs compile again, and CI compiles them.** All three
  carried `//go:build ignore`, so `go build ./...` never saw them and they had
  rotted onto an adapter API that no longer exists (`adapt.Register`,
  `chiAdapter.New`, per-route registration). They now use `Mount`, drop the routes
  the port does not serve, and wire the delivery senders. The build constraints are
  gone, so they cannot rot again silently.
- **BREAKING — `POST /auth/login` answers a second-factor account with a
  challenge instead of an error.** It was
  `403 {"error": "Two-factor authentication required", "code": "2FA_REQUIRED"}`
  and carried no `tempToken`, so the whole step-up half of the contract
  (`/2fa/verify`, and `/sms/*` + `/magic-link/*` in `mode: "2fa"`) was unreachable
  over HTTP even though those routes were implemented — the tests minted their own
  `tempToken`, which is why it survived. It is now the reference's pair of answers:
  `200 {"requiresTwoFactor": true, "tempToken": "<5-minute token>",
  "available2faMethods": [...]}`, or, when a policy demands a factor the account
  has not enrolled, `403 {"requires2FASetup": true, "tempToken": "…",
  "code": "2FA_SETUP_REQUIRED"}`. Neither body is the error envelope and neither
  sets a cookie, in bearer or cookie mode — nothing has been issued yet. A client
  that branched on `403 2FA_REQUIRED` at `/login` has to branch on
  `requiresTwoFactor` instead; the code itself is unchanged where it is still
  emitted, on `/2fa/disable`. `Service.Login` keeps its signature and still
  reports `ErrTwoFactorRequired`; `Service.LoginWithChallenge` is the form that
  returns the challenge.

### Added
- **`compatibility.go`: `CompatibilityNotes()`, the deviation register as data**,
  closing item 6 of #22. It returns the contract this port targets, the cookie and
  bearer conventions, and every known deviation from `awesome-node-auth` as a
  `[]Deviation` — each with a stable id, the route or surface affected, what this
  port does, what the reference does with a `file:line` citation, and why the
  standing rule (reproduce the reference, quirks included) was set aside.
  `ReferenceRevision` names the revision those citations resolve against.

  **The register is the single source of truth, and the README section is
  generated from it.** The README's "Deliberate deviations from the reference" is
  rendered from `CompatibilityNotes()` by `compatibility_markdown.go` and pinned by
  `TestREADMEIsGeneratedFromCompatibilityNotes`, which re-renders the register and
  compares it to the committed file byte for byte. It fails in both directions: a
  register edit that was not regenerated fails, and a README edit with no register
  edit behind it fails. Regenerate with
  `go test -run TestREADMEIsGeneratedFromCompatibilityNotes -update .`, which the
  section's own header comment says as well. Because the section is generated, the
  register's prose fields are markdown, and `Deviation` gained `Title` (the section
  heading) and optional `Notes` (extra labelled paragraphs) so no README content
  lives outside the register.

  This replaces a mirror test that bound identity only — it asserted that every id
  and citation appeared *somewhere* in the README. That caught a deletion and
  nothing else: an entry could be reworded, weakened, or reversed on either side
  and stay green, and a README line could assert the exact opposite of the data it
  claimed to mirror. `compatibility_test.go` still pins the set of ids, the
  `file:line` shape of every citation, and the wire facts each entry has to keep
  stating — that last one is not redundant with generation, because someone who
  weakens an entry *and* regenerates gets a consistent README; the pinned claims
  are what fails then.

  Nine deviations are registered, and `cookie-max-age-follows-configured-ttl` is
  the newest: this port derives each token cookie's `Max-Age` from the configured
  TTL (`wire.go`), so `DefaultConfig` emits `Max-Age=2592000` on the refresh
  cookie, where the reference hardcodes 7 days — `Max-Age=604800` — regardless of
  its own `refreshTokenExpiresIn` (`token.service.ts:195,199-202`). The access
  cookie matches at the default (both 15 minutes) and diverges on any custom
  `AccessTokenTTL`. Five entries were not written down anywhere before, and two of
  those are wire-visible to any client:
  `password-policy-on-reset-and-change` (the port answers `400 WEAK_PASSWORD` where
  the reference applies no strength check at all and hashes a two-character
  password, `auth.router.ts:801-825, 904-932`) and `totp-setup-omits-qrcode` (no
  `qrCode` data URL, `auth.router.ts:832-835`). The others are
  `one-time-tokens-are-base64url` (43 base64url characters, not 64 hex,
  `token.service.ts:270-272`), `advertised-2fa-methods-require-store-support`, and
  `csrf-cookie-not-reissued-with-tokens`. Nothing here changes behaviour; the
  register describes the port as it already is.
- **`delivery_password_email.go`: the same seam for the three §2 routes that could
  not deliver.** `Config.SendPasswordReset`, `Config.SendEmailVerification` and
  `Config.SendEmailChange` (with `auth.WithPasswordResetSender`,
  `auth.WithEmailVerificationSender` and `auth.WithEmailChangeSender`) receive the
  token minted by `POST /auth/forgot-password`,
  `POST /auth/send-verification-email` and `POST /auth/change-email/request`, which
  until now stored a credential and answered success without sending anything.
  Ready-made mailers `PasswordResetMailer`, `EmailVerificationMailer` and
  `EmailChangeMailer` render the built-in `reset_password`, `verify_email` and
  `email_change` templates — shipped since 0.1.0 and called by nothing — over any
  `MailerTransport`, alongside `PasswordResetURL`, `EmailVerificationURL` and
  `EmailChangeConfirmURL`. `/change-email/request` mails the **new** address: it
  verifies the new mailbox, as in the reference.

  **Not breaking, unlike the passwordless senders.** All three routes still answer
  `200 {"success": true}` and mail nothing when no sender is wired, because the
  reference has no not-configured check on any of them — it prefers a callback,
  falls back to a mailer, and silently succeeds with neither
  (`auth.router.ts:787-792, 956-961, 1027-1032`). A *failing* sender leaves the
  stored token in place and answers the reference's generic code-less `500` on the
  two authenticated routes.
- **`POST /auth/forgot-password` now answers `200 {"success": true}` even when
  delivery fails** — a deliberate divergence, and the only one here. The reference
  lets a throwing mailer reach `handleError` and answer `500`
  (`auth.router.ts:796-798`), which means a known address `500`s while an unknown
  one `200`s: the enumeration oracle the route exists to deny, recorded and marked
  `[UNTESTED]` in the contract, so no client can depend on it. `Auth.ForgotPassword`
  absorbs a delivery failure (`ErrDeliveryFailed`) and nothing else; a store that
  cannot persist the token still answers `500`, exactly as before. `Service.ForgotPassword`
  keeps reporting the failure to a direct library caller, and the swallowed failure
  is logged, so an operator whose mail gateway is down still has a signal.

  Recorded as `forgot-password-succeeds-on-delivery-failure` in
  `CompatibilityNotes()`, and so under **Deliberate deviations from the reference**
  in the README, which is generated from it.
- **`delivery.go`: the mail/SMS delivery seam for the passwordless send routes.**
  `Config.SendMagicLink` and `Config.SendSMSCode` (with `auth.WithMagicLinkSender`
  and `auth.WithSMSCodeSender`) receive the credential the route mints, since it
  cannot travel in the response body. It sits on `Config` beside
  `BuildTokenClaims` rather than behind a store-style optional interface: the
  reference configures delivery the same way, and a missing optional store means
  `NOT_IMPLEMENTED`, which already means something else on these routes.
  `Service.SendMagicLink` and `Service.SendSMSCode` now store the credential and
  then hand it to the sender, wiring up the `MailerTransport` that had been unused
  since 0.1.0.
- Ready-made senders: `MagicLinkMailer` / `NewMagicLinkMailer` (built-in
  `magic_link` template over any `MailerTransport`), `SMSTransport` with
  `HTTPSMSTransport` and `SMSTransportSender`, plus the two family literals
  `MagicLinkURL` (`<base>/magic-link/verify?token=…`) and `SMSCodeMessage`
  (`Your verification code is: …`). `HTTPSMSTransport` reproduces the reference
  gateway contract — `GET` with `username`/`password`/`phone`/`message` query
  parameters and an `X-API-Key` header — credentials-in-URL hazard included, so an
  existing gateway keeps working; the seam is the way out for a deployment whose
  provider accepts something safer.
- `Auth.SMSConfigured`, which `POST /auth/sms/send` prechecks with.
- `OpenAPIInfo.APIPrefix`, so the generated spec follows a non-default mount
  instead of hardcoding `/auth`.
- A conformance case that replays every documented operation against every mounted
  adapter, so the spec cannot describe a route nobody serves.

- **The served browser assets talk to the routes that exist.** `ui/auth.js` was
  calling `/auth/totp/setup`, `/auth/totp/verify`, `/auth/email/verify`,
  `/auth/email/change/*` and `/auth/metadata` — none of which any adapter mounts —
  sending snake_case bodies, and reading tokens out of a `tokens` object the
  server stopped returning in 0.2.0. It never sent `X-Auth-Strategy`, so the
  bearer delivery it assumed never happened.

  It is now a cookie client by default, like the reference: `credentials:
  'include'` on every call, the CSRF cookie mirrored into `X-CSRF-Token` and read
  with the `__Host-` → `__Secure-` → bare priority, and a single-flight
  refresh-and-retry on 401/403 that stops dead on `SESSION_REVOKED` instead of
  looping. `configure({bearer: true})` opts into header/localStorage delivery for
  a cross-origin page, sending the exact `X-Auth-Strategy: bearer` the server
  compares literally. The route and field names now match the router, and the
  surface covers the sessions, account, password, email, OAuth and linking routes
  0.2.0 added. `ui/auth.html` calls the SDK instead of hand-rolling fetches, and
  `ui/admin.html` lists the real endpoints.

  Three tests keep the assets honest: every path literal they contain must name a
  route the OpenAPI spec documents (which the conformance suite ties to the
  mount), none of the retired snake_case or `tokens` shapes may reappear, and
  `auth.js` must keep sending credentials, the CSRF header and the exact bearer
  strategy value.

- **`login_2fa.go`: the login second-factor challenge.**
  `Service.LoginWithChallenge` / `Auth.LoginWithChallenge` return a `LoginResult`
  that is either a session or a `*TwoFactorChallenge`; `WriteTwoFactorChallenge`
  writes it. `available2faMethods` is built from what the account can actually use
  — `TwoFactorMethodTOTP` for an enrolled authenticator, `TwoFactorMethodSMS` for a
  stored number *and* a configured `SendSMSCode`, `TwoFactorMethodMagicLink` for a
  configured `SendMagicLink` — plus, with no counterpart in the reference, the
  store capability each method needs, so a method is never advertised that would
  answer `501 NOT_IMPLEMENTED`. `CodeTwoFactorSetupRequired` is the new code. The
  step-up token is minted below both the password check and the
  email-verification gate, so a failed login hands out nothing.
- Conformance cases that log in over HTTP and drive `/2fa/verify`, `/sms/*` and
  `/magic-link/*` with the `tempToken` taken **out of the login response**, for all
  four adapters. Also pinned: a wrong password, an unknown address and an
  unverified address each carry no `tempToken`; a challenge token is refused by a
  route wanting a real access token (it is typed `temp`, unlike the reference's);
  and the advertised list for a TOTP-only, an SMS-only and a both-factors account.
- `ui/auth.html` presents the TOTP form off the login challenge, and
  `AuthSDK.login` tells a challenge apart from a session, firing
  `auth:2fa-required` instead of `auth:login`.

### Known limitations
- The `tempToken` in the `2FA_SETUP_REQUIRED` answer authenticates nothing here.
  The reference's is an ordinary access token, so there it gets the client into
  `/2fa/setup`; this port types it separately (a documented improvement) and both
  enrolment routes sit behind the access-token gate. Enrolment therefore needs a
  full session, and the served UI reports the situation rather than offering a
  form. Letting `/2fa/setup` accept a step-up token is a security decision of its
  own and has not been made.
- An OAuth login that needs a second factor still completes without one. The
  reference 302-redirects to `<redirectTo>/auth/2fa?tempToken=…&methods=…`
  (auth.router.ts:1298-1313); the port's OAuth callback has no 2FA branch at all.

## [0.2.0] - 2026-08-07

Aligns the HTTP surface with the family wire contract (#22): the full auth-router
surface (~32 routes across all four adapters) now matches the reference in
routes, response envelopes, cookies, error codes and CSRF, so the shipped
Angular, Flutter and `auth.js` clients work against this port with only a
base-URL change. This is a breaking release across the token format, the cookie
names, the response bodies and several constructor signatures — see the BREAKING
entries below. There are no known prior consumers other than the family's own
clients, which this release is what makes compatible.

### Changed
- **BREAKING — `GET /auth/me` returns the user object unwrapped.** It was
  `{"user": {...}}`; it is now the object itself, matching the reference and the
  shipped Angular, Flutter and `auth.js` clients.
- **BREAKING — `login`, `register` and `refresh` no longer return tokens or the
  user in the body by default.** Cookie mode (the default) answers
  `{"success": true}` — plus `"userId"` on register — and sets the cookies.
  Sending `X-Auth-Strategy: bearer` (exact, case-sensitive) switches to
  `{"success": true, "accessToken": "...", "refreshToken": "..."}` with **no**
  `Set-Cookie` at all, including no CSRF cookie.
- **BREAKING — cookies are renamed and prefix-resolved.** `access_token` and
  `refresh_token` become `accessToken` and `refreshToken`, and the written name
  is resolved per the reference rule: insecure → bare, secure + root path + no
  domain → `__Host-<name>`, otherwise `__Secure-<name>`. Because `Secure`
  defaults to true, the default names are now `__Host-accessToken`,
  `__Host-refreshToken` and `__Host-csrf-token`. Existing sessions are logged
  out on upgrade. Every read site tries `__Host-` → `__Secure-` → bare, so a
  client is never locked out by a configuration change; logout expires all three
  variants of each cookie.
- **BREAKING — errors are JSON, not `text/plain`.** Every error is
  `{"error": "<message>", "code": "<CODE>"}`, with `code` omitted where the
  reference emits none. The codes are the reference catalog
  (`INVALID_CREDENTIALS`, `EMAIL_NOT_VERIFIED`, `SESSION_REVOKED`,
  `INVALID_REFRESH_TOKEN`, `CSRF_INVALID`, …) plus `USER_EXISTS`,
  `WEAK_PASSWORD` and `INVALID_BODY`, which have no reference counterpart. A
  revoked session is `401 {"code": "SESSION_REVOKED"}` on both `POST /refresh`
  and, under `SessionCheckOn: allcalls`, on any middleware-protected route.
- **BREAKING — a missing or unusable access token is `403`, not `401`, and
  carries no `code`.** This reproduces the reference middleware exactly. It is
  surprising next to the 401s, and it means a client keying refresh-retry on 401
  will not retry on an expired access token — but that is the behaviour the
  shipped clients were built against, and `SESSION_REVOKED` stays the one coded
  401 on the refresh path.
- **BREAKING — `POST /auth/logout` never fails.** It revokes best-effort,
  expires every cookie variant and answers `200 {"success": true}` even with no
  token at all. It used to answer `400` without one. Revocation goes through the
  new `(*Auth).LogoutRequest`, which tries the refresh token from the body or
  cookie first and then falls back to the access-token cookie — the credential
  the reference logout reads. The fallback is not optional: the refresh cookie is
  scoped to `<prefix>/refresh` in every configuration whose name does not resolve
  to `__Host-`, so a browser sends nothing to `<prefix>/logout` and a
  refresh-token-only logout silently leaves the session live server-side.
- **BREAKING — `POST /auth/refresh` accepts an empty body in cookie mode** and
  answers `401 {"error": "No refresh token provided"}` (was `400`) when no token
  is present anywhere. The body is read first, the cookie second.
- **BREAKING — `CSRFMiddleware` now takes an `HTTPConfig`** and
  `DefaultCSRFConfig` takes no arguments; the cookie attributes moved into
  `HTTPConfig.Cookies`. Enforcement follows the reference matrix: only
  cookie-authenticated unsafe methods on routes that sit behind the auth
  middleware. `logout` is exempt — the reference deliberately leaves it
  unprotected — as are bearer requests and safe methods. Rejection is
  `403 {"error": "CSRF token validation failed", "code": "CSRF_INVALID"}`.
  The exemption table is the contract for every route added later and is pinned
  route by route against the reference: `/2fa/verify` and
  `/change-email/confirm` are exempt (neither has an auth gate), while
  `/link-request` is **not** — it is the one unauthenticated route the reference
  CSRF-checks, via a manual double-submit inside the handler. The mount prefix is
  now located anywhere on a segment boundary in the request path, so an adapter
  mounted on a gin/echo group or a chi `Route` (URL `<base><prefix>/<route>`) is
  still enforced instead of silently unprotected.

  "Cookie-authenticated" is literal: a mutating request that carries no
  `accessToken` cookie is passed through to the access-token gate, which answers
  `403 {"error": "No access token provided"}` with **no** `code`. That is the
  reference's ordering — it extracts the token first and only then reaches its
  CSRF branch (`auth.middleware.ts:29-42`) — and it is what a client with neither
  credential now sees, where an earlier revision of this port answered
  `CSRF_INVALID`. `POST /auth/link-request` is the exception: it has no auth gate
  behind it, so it stays enforced with no credential at all, mirroring the
  reference's hand-written check (`auth.router.ts:1489-1495`). Without that carve-out
  a pure cross-site form post — no cookies, no `Authorization`, no headers —
  would reach the handler and overwrite an in-flight account-link token.
  One term of that route's reference check is **deliberately not reproduced**: the
  reference gates its manual check on `config.csrf.enabled` alone
  (`auth.router.ts:1489`), with no bearer exemption, so it refuses a
  bearer-authenticated `POST /auth/link-request` that carries no double-submit
  pair; this port exempts a real `Authorization: Bearer` credential there as it
  does everywhere else. `Authorization` is not CORS-safelisted, so no cross-site
  page can set it — the exemption costs no CSRF protection — and the family
  contract records the reference's behaviour as a mismatch that breaks native
  bearer clients. A client that sends the pair is accepted by both.

  The carve-out is matched against **every** reading of where the mount prefix
  sits in the request path, not just the leftmost. The middleware is told the
  prefix but never the base a host mounted it under, so it has to search for it —
  and the search is ambiguous when the base ends in the same segment as the prefix.
  A host that groups its API under `/auth` and keeps the default `/auth` prefix
  serves `/auth/auth/link-request`, which resolves at the leftmost occurrence to
  `/auth/link-request`: in neither route table, so it fell through to the
  cookie test, and a forgery carries no cookie. That combination left
  `POST /link-request` unenforced under a supported mount shape — a cross-site form
  post reached the handler, wrote the account-link token and mailed the address.
  Exemptions are still read from the leftmost occurrence only: path parameters are
  part of the path, so honouring a later one would let
  `DELETE /auth/linked-accounts/auth/login` borrow `/login`'s exemption. The
  remaining cost of a colliding base is over-enforcement, not under-enforcement —
  such a deployment also fails to recognise its own exempt routes, so a browser that
  still holds an access cookie is CSRF-checked on `POST /login`. That is
  pre-existing and fail-closed; giving the middleware the base path is the real fix
  and is an API change.
- **BREAKING — gin and echo now agree with net/http on cookie attributes.** Gin
  used to give the refresh cookie an arbitrary lifetime of ten times the access
  token's; both now write through the same serialiser, so the four adapters emit
  identical bytes.
- The CSRF cookie is distributed by router-level auto-init only, as in the
  reference — a request without a readable one gets a fresh 32-hex-character
  token. Unlike the reference, it is not additionally rotated inside
  login/refresh, which would emit two conflicting `Set-Cookie` headers for the
  same name on a first login. The client-visible behaviour is unchanged.

- **BREAKING — `auth.NewAPIKeyService` now takes the bcrypt cost:**
  `NewAPIKeyService(bcryptCost int)`. `Create` stores a bcrypt hash of the key,
  so it carried the same hardcoded cost as passwords and was equally
  unreachable; an operator raising `Config.BcryptCost` would otherwise still get
  key hashes pinned at 10. Pass `0` for the default — including from a
  verify-only call site, since `Verify` reads the cost out of the stored hash
  and never produces one. Existing keys keep verifying at whatever cost they
  were written with. Callers update as
  `auth.NewAPIKeyService()` → `auth.NewAPIKeyService(0)`.

### Added
- `Config.BcryptCost` and `auth.WithBcryptCost`, closing item 2 of #25. This is
  the port's spelling of the reference's `AuthConfig.bcryptSaltRounds`; "cost" is
  what `x/crypto/bcrypt` calls the parameter. The default is unchanged:
  `DefaultConfig` sets `bcrypt.DefaultCost`, and a zero value means "unset",
  which resolves to `bcrypt.DefaultCost` and never to `bcrypt.MinCost`.
  `Config.validate` rejects anything outside `[bcrypt.MinCost, bcrypt.MaxCost]`,
  and a cost explicitly configured *below* `DefaultCost` is reported once
  through `Config.Logger` at construction — legal, since the test suites need
  it, but never silent.
- `auth.NewWithConfig(cfg Config, opts ...Option)`, closing item 3 and the root
  cause of #25. `New` builds its `Config` internally and the exported `Option`
  set has always been narrower than `Config`, so the individual TTLs and
  `EmailVerificationMode` were unreachable from outside the package. Taking the
  struct fixes that class of gap once and cannot drift as `Config` grows.
  Options still apply on top, so the two styles compose. (Item 1, the single
  signing secret, is untouched and #25 stays open for it.)
- `wire.go`: the shared conventions in the root package (stdlib only) —
  `HTTPConfig`, `CookieOptions`, `HTTPError` and the error catalog,
  `WriteJSON`/`WriteHTTPError`/`WriteSuccess`/`WriteTokens`, `CookieValue`,
  `IsBearerRequest`, `AccessTokenFromRequest`, `RefreshTokenFromRequest`. Routes
  added by later PRs call these rather than re-deriving shapes.
- `MountWithConfig` and `NewWithConfig` on all four adapters, so the mount prefix
  and cookie policy are configurable and identical across frameworks.
- `auth.WithSessionCheckOn`, without which the middleware's `SESSION_REVOKED`
  branch was unreachable through `auth.New`.
- `Service.TokenTTLs`, so cookie lifetimes track token lifetimes instead of
  being hardcoded.
- `adapter/internal/wiretest`: one conformance suite asserting status, exact
  body key set, exact `Set-Cookie` attributes and both delivery modes, run
  against all four adapters.

### Known limitations
- `openapi.go` and the served `ui/auth.js` still describe and consume the
  pre-0.2.0 shapes (`{"tokens": …}`, snake_case request fields). Bringing them
  onto the new contract is follow-up work, tracked with the rest of #22.

## [0.1.0] - 2026-08-02

First tagged release. The repository had never been tagged, so this release
carries everything built so far, including the four fixes below. Earlier work is
listed under "Pre-release baseline" and was only ever available as a pseudo-version.

### Added
- **OAuth 2.0 + Account Linking** (`oauth.go`): `OAuthService`, `GoogleProvider`, `GitHubProvider`, `HandleCallback`, `MemoryLinkedAccounts`, `PendingLinkStore`, `LinkedAccountStore`
- **SSE (Server-Sent Events)** (`sse.go`): `SseHub`, `SseDistributor` interface, `ServeSSE` handler with 30-second keepalive pings
- **Outbound Webhooks** (`webhooks.go`): `WebhookDispatcher`, `VerifyWebhookSignature`, HMAC-SHA256 signed delivery
- **Telemetry** (`telemetry.go`): `TelemetryStore` interface, `MemoryTelemetryStore`, `TelemetryFilter`
- **Mail** (`mailer.go`): `MailerTransport` interface, `HTTPMailerTransport`, `MailTemplater` with built-in English and Italian templates (reset_password, magic_link, verify_email, email_change)
- **OIDC IDP** (`idp.go`): `IDP` with Discovery, JWKS, Authorization, Token, UserInfo endpoints; RS256 JWT signing (stdlib only, no external JWT library)
- **MCP Server** (`mcp.go`): JSON-RPC 2.0 MCP tool server exposing auth operations for AI editors (tools/list, tools/call)
- **OpenAPI 3.0** (`openapi.go`): `GenerateOpenAPISpec` returning a complete spec for all auth endpoints
- **Embedded UI** (`ui.go`, `ui/`): `ServeAdminUI`, `ServeAuthUI`, `ServeAuthJS` backed by `embed.FS`
  - `ui/admin.html` — single-page admin dashboard
  - `ui/auth.html` — login/register/magic-link/TOTP UI
  - `ui/auth.js` — vanilla JS browser SDK (~3KB, no dependencies)
- **Examples**: `examples/chi-postgres/`, `examples/gin-mongodb/`, `examples/echo-sqlite/`
- **Community files**: CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md, issue templates, PR template
- **Email verification mode** (`config.go`, `service.go`): `Config.EmailVerificationMode`, one of `none`|`lazy`|`strict`, default `none`. Previously `Register` hardcoded `IsEmailVerified: true`, which made the verification flow a no-op for self-registered users. `none` keeps the old behaviour exactly: `Register` marks the address verified, and `Login` still refuses any address that is unverified for another reason. `lazy` registers unverified and allows login; `strict` registers unverified and refuses login until the address is confirmed. `lazy` is the only mode that relaxes the pre-existing `Login` gate, so an embedder that does not set the field sees no behaviour change.

### Known limitations
- `EmailVerificationMode: strict` gates `Login`, not access as a whole: `Register` still returns a usable token pair, so a caller can hold a session without ever verifying (#21).
- `EmailVerificationMode: strict` is not reachable over HTTP: no adapter route exposes `SendVerificationEmailToken` or `VerifyEmail` (#9).
- `EmailVerificationMode: lazy` has no grace deadline; the Node reference expires it via `emailVerificationDeadline`, and the Go `User` has no such field.

### Changed
- **BREAKING — access and refresh tokens are now standard HS256 JWTs** (`token.go`): tokens are emitted as `base64url(header).base64url(claims).base64url(signature)` with a JOSE header of `{"alg":"HS256","typ":"JWT"}`, replacing the previous two-segment `payload.signature` format. Tokens issued before the upgrade will not validate. The signature is HMAC-SHA256 over the RFC 7515 §5.1 signing input — the ASCII string `base64url(header) + "." + base64url(claims)`, both segments unpadded — so the JOSE header is covered by the signature. Verification enforces an explicit `HS256` allow-list keyed on a strictly-named lowercase `alg` member, so `alg: none`, algorithm-confusion tokens and headers that only spell the member `ALG`/`Alg` are all rejected. Access and refresh tokens now also carry `email`, `role`, `isEmailVerified` and `isTotpEnabled` claims

## Pre-release baseline (never tagged)

### Added
- Core auth service: Register, Login, Refresh, Logout, Me
- Password reset flow: ForgotPassword, ResetPassword, ChangePassword
- Magic Link: SendMagicLink, VerifyMagicLink
- SMS OTP: SendSMSCode, VerifySMSCode
- TOTP 2FA: SetupTOTP, VerifyTOTPSetup, VerifyTOTP, DisableTOTP
- Email verification: SendVerificationEmailToken, VerifyEmail
- Email change: RequestEmailChange, ConfirmEmailChange
- Session management: ListSessions, RevokeSessionByID, CleanupExpiredSessions
- User metadata store and service helpers
- RBAC: CreateRole, AssignRole, UserHasPermission
- Multi-tenancy: CreateTenant, AddUserToTenant
- API Keys: APIKeyService, APIKeyMiddleware
- Event Bus: EventBus, Subscribe, Publish
- HTTP adapters: net/http, Chi, Gin, Echo
- In-memory stores: MemoryUserStore, MemorySessionStore, MemoryMetadataStore, MemoryRolesPermissionsStore, MemoryTenantStore
- Custom token claims via BuildTokenClaims hook
