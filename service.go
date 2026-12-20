package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// Service is the main entry point for authentication operations.
type Service struct {
	cfg      Config
	users    UserStore
	sessions SessionStore
	metadata UserMetadataStore
	rbac     RolesPermissionsStore
	tenants  TenantStore
	now      func() time.Time
	// sleep waits d: time.Sleep, held here beside now so that a test can
	// record the wait a minimum response time asks for instead of sleeping it.
	// It takes no context on purpose: the wait must not end when the client
	// goes away. See Auth.ForgotPassword.
	sleep func(d time.Duration)
	// compareHash is the comparison the two password logins make —
	// bcrypt.CompareHashAndPassword, held here so that a test can count the
	// comparisons a login runs and read their cost off the hash it is handed.
	// See passwordMatches.
	compareHash func(hashedPassword, password []byte) error
	// dummyHash is what passwordMatches compares against when there is no
	// hash to compare: computed once, on first use, at the deployment's cost.
	// See dummyPasswordHash.
	dummyHashOnce sync.Once
	dummyHash     []byte
}

type ServiceOption func(*Service)

func WithMetadataStore(store UserMetadataStore) ServiceOption {
	return func(s *Service) { s.metadata = store }
}

func WithRolesPermissionsStore(store RolesPermissionsStore) ServiceOption {
	return func(s *Service) { s.rbac = store }
}

func WithTenantStore(store TenantStore) ServiceOption {
	return func(s *Service) { s.tenants = store }
}

// NewService builds an auth service with validated configuration.
func NewService(cfg Config, users UserStore, sessions SessionStore, opts ...ServiceOption) (*Service, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if users == nil || sessions == nil {
		return nil, errors.New("auth: stores are required")
	}
	// The option promises that a reset ends the account's sessions, and only a
	// store that can revoke them all at once, or list them by user, can keep
	// that promise. Refusing here is the alternative to a reset that answers
	// success and revokes nothing.
	if cfg.RevokeSessionsOnPasswordReset {
		_, bulk := sessions.(UserSessionRevoker)
		_, admin := sessions.(SessionAdminStore)
		if !bulk && !admin {
			return nil, errors.New("auth: RevokeSessionsOnPasswordReset needs a session store that implements UserSessionRevoker (RevokeSessionsForUser) or SessionAdminStore (ListSessionsForUser and RevokeSessionByID), and this one implements neither")
		}
	}
	if cfg.RevokeOtherSessionsOnPasswordChange {
		_, bulk := sessions.(OtherSessionsRevoker)
		_, admin := sessions.(SessionAdminStore)
		if !bulk && !admin {
			return nil, errors.New("auth: RevokeOtherSessionsOnPasswordChange needs a session store that implements OtherSessionsRevoker (RevokeOtherSessionsForUser) or SessionAdminStore (ListSessionsForUser and RevokeSessionByID), and this one implements neither")
		}
	}
	svc := &Service{
		cfg:         cfg,
		users:       users,
		sessions:    sessions,
		now:         time.Now,
		sleep:       time.Sleep,
		compareHash: bcrypt.CompareHashAndPassword,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}
	// A cost below the library default is legal — the test suites rely on it —
	// but it is never what a deployment wants, and the symptom (hashes that are
	// cheap to attack) is invisible from outside. validate stays a pure
	// value-in/error-out check in the style of its neighbours, so the one-shot
	// notice goes here, where construction already has the Logger.
	if cfg.BcryptCost != 0 && cfg.BcryptCost < bcrypt.DefaultCost {
		svc.logf("auth: bcrypt cost %d is below the default %d; password hashes will be cheaper to crack", cfg.BcryptCost, bcrypt.DefaultCost)
	}
	// Both are legal together, and the gate wins (see registerIssuesSession),
	// so a deployment that expected registration to log people in is told once
	// why it does not.
	if cfg.IssueSessionOnRegister && svc.emailVerificationMode() == EmailVerificationModeStrict {
		svc.logf("auth: IssueSessionOnRegister is on, but EmailVerificationMode is strict: POST /register issues no session for an unverified account; it logs in after verifying the address")
	}
	// An invitation nobody can deliver is refused by the admin route rather
	// than created, which reads as a broken route unless the operator is told
	// why once.
	if cfg.Invitations != nil && cfg.SendInvitation == nil {
		svc.logf("auth: invitations are configured with no Config.SendInvitation: POST <admin>/api/users/invitations refuses to invite unless AdminOptions.RevealInvitationToken hands the token to its caller")
	}
	return svc, nil
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// registrableEmail reports whether email, already normalised, has the form of
// an address a message can be sent to over the internet: a plain mailbox
// (plainMailbox) of at most 254 bytes, 64 of them before the @, at a domain
// name of two labels or more, each of 1 to 63 bytes with no hyphen at either
// end and, in ASCII, only letters, digits and hyphens. A domain written in
// another script is accepted as it is. It is a check of form: whether the
// domain exists and the mailbox is the person's is what the verification mail
// is for, so a reserved name such as example.invalid passes.
func registrableEmail(email string) bool {
	if len(email) > 254 || !plainMailbox(email) {
		return false
	}
	at := strings.LastIndexByte(email, '@')
	if at > 64 {
		return false
	}
	labels := strings.Split(email[at+1:], ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			ascii := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-'
			if !ascii && r < utf8.RuneSelf {
				return false
			}
		}
	}
	return true
}

// Register creates a user and, when Config.IssueSessionOnRegister allows it,
// opens a session for them.
//
// The two fields are required, and their absence is refused before any store is
// touched — the order the default register handler on the private dev line
// node-auth works in, which throws AuthError('Email and password are required',
// 'INVALID_INPUT', 400) before it hashes the password or calls userStore.create
// (node-auth auth.router.ts:515-525, resolved against DevLineRevision). That is
// the dev line and not the published reference at ReferenceRevision, whose
// /register is mounted only when the host supplies options.onRegister
// (auth.router.ts:713) and which has no default handler and no INVALID_INPUT
// code at all. Without the check an empty password reached the length test and
// came back as ErrWeakPassword, which tells a caller who sent no password to
// choose a stronger one, and an empty address reached the store and created a
// user with a blank email.
//
// The check runs after normalisation, so an address that is only whitespace is
// refused here rather than stored as the empty string. The dev line tests the
// untrimmed body value and would accept it; this is the narrower reading, and
// it can only refuse a request the dev line would have turned into an account
// with no usable address.
//
// Whether a successful call also opens a session is the instance's choice,
// Config.IssueSessionOnRegister — off by default, as in the reference — and
// even when it is on, the account must be one POST /login
// would log straight in (see registerIssuesSession). When no session is opened
// the returned AuthTokens is the zero value. See the register-issues-a-session
// entry in CompatibilityNotes.
func (s *Service) Register(ctx context.Context, in RegisterInput) (User, AuthTokens, error) {
	var zeroTokens AuthTokens
	in.Email = normalizeEmail(in.Email)
	if in.Email == "" || in.Password == "" {
		return User{}, zeroTokens, ErrInvalidInput
	}
	if s.cfg.CheckEmailOnRegister && !registrableEmail(in.Email) {
		return User{}, zeroTokens, ErrInvalidEmail
	}
	if len(in.Password) < s.cfg.MinPasswordLen {
		return User{}, zeroTokens, ErrWeakPassword
	}

	if _, err := s.users.GetUserByEmail(ctx, in.Email, in.TenantID); err == nil {
		return User{}, zeroTokens, ErrUserExists
	}

	pwHash, err := hashPassword(in.Password, s.cfg.BcryptCost)
	if err != nil {
		return User{}, zeroTokens, err
	}
	userID, err := newID("usr")
	if err != nil {
		return User{}, zeroTokens, err
	}
	now := s.now()
	created, err := s.users.CreateUser(ctx, User{
		ID:              userID,
		Email:           in.Email,
		PasswordHash:    pwHash,
		TenantID:        in.TenantID,
		IsEmailVerified: s.emailVerificationMode() == EmailVerificationModeNone,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		return User{}, zeroTokens, fmt.Errorf("auth: create user: %w", err)
	}
	// node-auth auth.router.ts:813: identity.user.created, once the account
	// exists. It comes before the session, in the order the family's
	// implementation of the option in awesome-node-auth takes (publishRouterEvent,
	// then completeLocalLogin): a session that fails to open leaves the account
	// created and announced, and the error returned.
	s.publish(ctx, func() Event {
		return Event{
			Name:   EventUserCreated,
			UserID: created.ID,
			Data:   map[string]any{"email": created.Email, "method": registerMethodDefault},
		}
	})
	s.sendVerificationOnRegister(ctx, created, in)
	if !s.registerIssuesSession(created) {
		return created, zeroTokens, nil
	}
	// The login's own tail: the same session row and the same
	// identity.auth.login.success with method "local" a password login raises.
	tokens, err := s.completeLocalLogin(ctx, created, nil)
	if err != nil {
		return User{}, zeroTokens, err
	}
	return created, tokens, nil
}

// sendVerificationOnRegisterFailedLog is the Logger format of a verification
// mail Register could not send (Config.SendVerificationOnRegister).
const sendVerificationOnRegisterFailedLog = "auth: register: the verification mail for user %s was not sent: %v"

// sendVerificationOnRegister mails the account Register has just created its
// verification link, when Config.SendVerificationOnRegister is on and the
// address was left unverified. It never fails the registration: see
// Config.SendVerificationOnRegister.
func (s *Service) sendVerificationOnRegister(ctx context.Context, created User, in RegisterInput) {
	if !s.cfg.SendVerificationOnRegister || created.IsEmailVerified || s.cfg.SendEmailVerification == nil {
		return
	}
	if _, ok := s.users.(EmailVerificationStore); !ok {
		return
	}
	if _, err := s.SendVerificationEmailToken(ctx, EmailVerificationInput{
		UserID:   created.ID,
		TenantID: created.TenantID,
		LinkBase: in.LinkBase,
		Lang:     in.Lang,
	}); err != nil {
		s.logf(sendVerificationOnRegisterFailedLog, created.ID, err)
	}
}

// registerIssuesSession reports whether Register opens a session for the
// account it has just created: Config.IssueSessionOnRegister is on, and
// POST /login would log this account straight in — its email-verification
// gate lets it through and no second factor is required of it. The two
// predicates are loginPassword's own, so the registration can never be more
// permissive than the login (#21, the family spec's "email verification wins").
func (s *Service) registerIssuesSession(user User) bool {
	if !s.cfg.IssueSessionOnRegister {
		return false
	}
	return !s.emailVerificationBlocksLogin(user) && !s.requiresTwoFactor(user)
}

// emailVerificationBlocksLogin is the login's email-verification gate: an
// unverified address may log in only under EmailVerificationModeLazy. It is
// shared by loginPassword and registerIssuesSession so the two cannot drift.
func (s *Service) emailVerificationBlocksLogin(user User) bool {
	return !user.IsEmailVerified && s.emailVerificationMode() != EmailVerificationModeLazy
}

// Login verifies a password and issues a session, reporting a 2FA-gated account
// as ErrTwoFactorRequired.
//
// It is the narrow form of LoginWithChallenge, which is what the HTTP adapters
// call: the sentinel can say that a second factor is needed and nothing more, and
// the step-up routes need the token that comes with the challenge. Kept as it was
// for direct callers. See login_2fa.go.
//
// It shares the password path with LoginWithChallenge but stops at the decision
// rather than at the built challenge, so the sentinel is reported whenever a
// second factor is *required* and not merely whenever one could be minted. Going
// through the challenge would make this wrapper fail wherever minting fails —
// Config.BuildTokenClaims returning an error is enough (token.go:66-71) — and
// answer a 2FA account with that error instead of ErrTwoFactorRequired. Nothing
// is minted here: the token this call cannot return is never built.
func (s *Service) Login(ctx context.Context, in LoginInput) (User, AuthTokens, error) {
	var zeroTokens AuthTokens
	user, secondFactor, err := s.loginPassword(ctx, in)
	if err != nil {
		return User{}, zeroTokens, err
	}
	if secondFactor {
		return User{}, zeroTokens, ErrTwoFactorRequired
	}
	tokens, err := s.completeLocalLogin(ctx, user, &in)
	if err != nil {
		return User{}, zeroTokens, err
	}
	return user, tokens, nil
}

func (s *Service) Refresh(ctx context.Context, refreshToken string) (AuthTokens, error) {
	claims, err := s.parseToken(refreshToken, "refresh")
	if err != nil {
		return AuthTokens{}, err
	}

	tokHash := hashToken(refreshToken)
	session, err := s.sessions.GetSessionByRefreshTokenHash(ctx, tokHash)
	if err != nil {
		s.announceReplayedRefresh(ctx, claims, err)
		return AuthTokens{}, ErrSessionNotFound
	}
	if session.RevokedAt != nil {
		return AuthTokens{}, ErrSessionRevoked
	}
	if s.now().After(session.ExpiresAt.Add(s.cfg.ClockSkew)) {
		return AuthTokens{}, ErrInvalidToken
	}
	if session.ID != claims.Sid || session.UserID != claims.Sub {
		return AuthTokens{}, ErrInvalidToken
	}

	user, err := s.users.GetUserByID(ctx, claims.Sub, claims.Tid)
	if err != nil {
		return AuthTokens{}, ErrInvalidToken
	}

	newRefresh, refreshExp, err := s.issueToken(ctx, user, session.ID, "refresh", s.cfg.RefreshTokenTTL)
	if err != nil {
		return AuthTokens{}, err
	}
	// The access token carries the session's authentication context unchanged:
	// a refresh proves possession of the refresh token, not a factor, so it
	// neither adds a method nor moves auth_time or mfa_at.
	newAccess, _, err := s.mintToken(ctx, user, session.ID, "access", s.cfg.AccessTokenTTL, sessionAuthClaims(session))
	if err != nil {
		return AuthTokens{}, err
	}

	session.RefreshTokenHash = hashToken(newRefresh)
	session.ExpiresAt = refreshExp
	if err := s.sessions.UpdateSession(ctx, session); err != nil {
		s.announceReplayedRefresh(ctx, claims, err)
		return AuthTokens{}, err
	}
	// node-auth auth.router.ts:733, the only session.* name either tree raises.
	//
	// previousSessionId is the dev line's `payload.sid` — the session the
	// presented refresh token named — and SessionID is the session that now
	// holds the rotated token. In this port those are the same string, because
	// rotation here rewrites the refresh-token hash of the existing session
	// while the reference opens a new session and revokes the old one. That is
	// registered as session-rotated-reports-one-session-id; a subscriber
	// tracking session lineage has to read it there before it treats the two
	// keys as a pair.
	s.publish(ctx, func() Event {
		return Event{
			Name:      EventSessionRotated,
			UserID:    user.ID,
			SessionID: session.ID,
			Data:      map[string]any{"previousSessionId": claims.Sid},
		}
	})
	return AuthTokens{AccessToken: newAccess, RefreshToken: newRefresh, ExpiresIn: s.cfg.AccessTokenTTL}, nil
}

func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	claims, err := s.parseToken(refreshToken, "refresh")
	if err != nil {
		return err
	}
	tokHash := hashToken(refreshToken)
	session, err := s.sessions.GetSessionByRefreshTokenHash(ctx, tokHash)
	if err != nil {
		return ErrSessionNotFound
	}
	if session.ID != claims.Sid {
		return ErrInvalidToken
	}
	now := s.now()
	session.RevokedAt = &now
	if err := s.sessions.UpdateSession(ctx, session); err != nil {
		return err
	}
	// node-auth auth.router.ts:692, after the cookies are cleared and on the
	// success path only: the route's catch clears them a second time and
	// publishes nothing (node-auth auth.router.ts:697-701). The payload is the
	// two identifiers and no data key at all — the one reachable site in the
	// vocabulary that carries neither.
	//
	// The dev line reads both off the access-token cookie it decoded into
	// req.user; this port reads them off the refresh token the caller
	// presented, because that is the credential Logout takes. They name the same
	// session either way, and the point both trees share is the one that
	// matters: neither reads the authenticated principal from the context, so a
	// logout answers for the session whose token was spent rather than for
	// whoever the request happened to be authenticated as.
	s.publish(ctx, func() Event {
		return Event{Name: EventAuthLogout, UserID: claims.Sub, SessionID: claims.Sid}
	})
	return nil
}

// Authenticate verifies an access token and returns the user it names, read
// from the UserStore. The token's signature, type, issuer and lifetime are
// checked, the session is validated when Config.SessionCheckOn is "allcalls",
// and the user is loaded; the failure sentinels are ErrInvalidToken — for a
// user the store no longer has, too — ErrSessionNotFound and ErrSessionRevoked.
//
// It is not the adapters' auth gate any more: since #31 their Middleware calls
// VerifyAccess, which reads no user store, as the reference's authMiddleware
// does. Authenticate stays for the callers that need the stored row behind a
// token — the IdP's userinfo endpoint, the identity half of POST /link-request —
// and for a host that wants deletion to take effect on its own routes at once.
//
// The user comes back with the optional stores' enrichment — metadata, roles,
// permissions, tenants — each a local store read that never fails the request:
// a store error is logged and the field left empty. What Authenticate does not
// do is run Config.BuildTokenClaims, so CustomClaims is nil: the builder is a
// mint-time hook — with a ClaimsWebhook behind it, a network round trip — and
// Me is the call that runs it, for the one route whose body is the profile.
func (s *Service) Authenticate(ctx context.Context, accessToken string) (User, error) {
	claims, err := s.parseToken(accessToken, "access")
	if err != nil {
		return User{}, err
	}
	if err := s.validateSessionForAccess(ctx, claims); err != nil {
		return User{}, err
	}
	user, err := s.users.GetUserByID(ctx, claims.Sub, claims.Tid)
	if err != nil {
		return User{}, ErrInvalidToken
	}
	return s.enrichFromStores(ctx, user), nil
}

// VerifyAccess verifies an access token and returns the principal it carries,
// built from the verified claims without reading the UserStore. It is what the
// adapters' Middleware calls for every request to a protected route.
//
// This is the reference's authMiddleware (awesome-node-auth v1.10.8
// auth.middleware.ts:44-61): it verifies the token, consults the session store
// only for the allcalls check, and hands the route the verified payload as
// req.user. It never reads the user store, so a token whose user has since been
// deleted still reaches the handler, and each handler answers for the missing
// user itself — GET /me, /change-password, /send-verification-email and
// /change-email/request with the reference's 404 "User not found" (#31).
//
// The checks are Authenticate's up to the user lookup, with the same sentinels:
// ErrInvalidToken for a token that does not verify, and, under
// SessionCheckOn "allcalls", ErrSessionNotFound or ErrSessionRevoked for a
// session that is gone — SESSION_REVOKED on the wire, unchanged. The principal
// is UserFromRS256Claims of the payload: the six base claims (sub, email,
// role, loginProvider, isEmailVerified, isTotpEnabled) plus tid. CustomClaims
// is nil, as Authenticate leaves it. Fields the token cannot carry —
// PasswordHash, FirstName, PhoneNumber, CreatedAt and the rest of the stored
// row — are zero; a handler that needs them reads the store, as the
// reference's handlers do.
//
// The optional stores' enrichment is kept: Metadata, Roles, Permissions and
// Tenants are filled as Authenticate fills them, keyed by the token's subject,
// because host handlers behind the middleware read them off UserFromContext for
// their own authorisation decisions. It is the one read the reference's gate
// does not make, and it cannot fail the request.
//
// The consequence is the reference's, and it is a posture: deleting a user no
// longer locks out an access token already issued to them. The token keeps
// passing the gate until it expires — Config.AccessTokenTTL — unless
// SessionCheckOn is "allcalls" and the session was revoked, which is what
// Service.DeleteAccount does first.
func (s *Service) VerifyAccess(ctx context.Context, accessToken string) (User, error) {
	claims, payload, err := s.accessTokenPayload(accessToken)
	if err != nil {
		return User{}, err
	}
	if err := s.validateSessionForAccess(ctx, claims); err != nil {
		return User{}, err
	}
	user := UserFromRS256Claims(payload)
	// CustomClaims stays nil, as Authenticate leaves it: the payload is not
	// re-exposed as claims a host route could echo back, and the hook's
	// output is Me's to render.
	user.CustomClaims = nil
	return s.enrichFromStores(ctx, user), nil
}

// Me is the profile GET /me renders: the token verified as VerifyAccess
// verifies it, the user then read from the UserStore, and CustomClaims filled
// from Config.BuildTokenClaims, so that the body reflects the hook the way the
// reference's /me does — its body is buildPayload(user) (auth.router.ts:656-680).
//
// A user the store no longer has is ErrUserNotFound, the reference's
// 404 {"error":"User not found"} (awesome-node-auth v1.10.8
// auth.router.ts:1182-1185): its gate lets the token through and the handler's
// own findById misses. Before #31 this was ErrInvalidToken. A builder failure
// is logged and leaves CustomClaims nil rather than failing the call, as it
// always has: /me is a read, and a read should not go dark because a mint-time
// hook is down.
func (s *Service) Me(ctx context.Context, accessToken string) (User, error) {
	claims, err := s.parseToken(accessToken, "access")
	if err != nil {
		return User{}, err
	}
	if err := s.validateSessionForAccess(ctx, claims); err != nil {
		return User{}, err
	}
	user, err := s.users.GetUserByID(ctx, claims.Sub, claims.Tid)
	if err != nil {
		return User{}, userLookupError(err)
	}
	return s.enrichCustomClaims(ctx, s.enrichFromStores(ctx, user)), nil
}

// The `data.method` values the dev line writes on identity.auth.login.success
// and identity.user.created. They are wire — a subscriber switches on them —
// so they are spelled once here rather than at each of the six sites that use
// them.
//
// Three of the four login values are spelled exactly like the
// available2faMethods entries in login_2fa.go, and are deliberately not shared
// with them. That list answers "which second factors can this user present";
// this one answers "which credential completed this login", and they coincide
// only because three credentials happen to be usable as either. A shared
// constant would make the wrong site compile on the day one list grows a value
// the other does not have.
//
// There is no fifth login value. AUTH_LOGIN_SUCCESS covers five publication
// points in the dev line and four methods, because the two magic-link sites —
// the direct login and the step-up branch of the same route — both write
// 'magic-link' (node-auth auth.router.ts:1269, :1284).
const (
	loginMethodLocal     = "local"      // node-auth auth.router.ts:651
	loginMethodTOTP      = "totp"       // node-auth auth.router.ts:970
	loginMethodMagicLink = "magic-link" // node-auth auth.router.ts:1269, :1284
	loginMethodSMS       = "sms"        // node-auth auth.router.ts:1410
	// registerMethodDefault is the 'default' half of
	// `options.onRegister ? 'custom' : 'default'` (node-auth
	// auth.router.ts:815). This port has no onRegister hook — see the
	// register-route-is-always-mounted deviation — so it is the only half
	// reachable here, and 'custom' is never written.
	registerMethodDefault = "default"
)

// publish raises the event build returns on Config.Events, carrying the request
// provenance from ctx, and does nothing whatever when no bus is configured.
//
// This is the port of publishRouterEvent's first line — `if (!eventBus)
// return;` (node-auth auth.router.ts:430) — and of the `?.` in the
// configurator's `this.options.eventBus?.publish(...)` (node-auth
// auth-configurator.ts:92). Most deployments subscribe to nothing, so the nil
// path is the hot one and it has to be free.
//
// That is why the parameter is a builder and not an Event. Every payload in
// this file is an Event with a map[string]any literal inside it, and a value
// parameter would build and allocate that map at all nineteen sites on every
// request whether or not anybody is listening. Passing a closure that is only
// ever called moves the whole construction behind the nil check; the closure
// itself does not escape — publish neither stores it nor lets it outlive the
// call — so escape analysis keeps it on the stack and the nil case allocates
// nothing at all. TestPublishWithoutBusAllocatesNothing pins that, because it
// is a property of the compiler's analysis rather than of the source, and a
// later edit that let build escape would quietly cost every deployment.
//
// PublishContext and never Publish. Publish alone would drop CorrelationID, IP
// and UserAgent — the three fields no Service method can see, because they live
// on the request and reach here only through the carrier an adapter installed
// (event_context.go). Losing them is invisible to a test that does not assert
// them and is exactly what the carrier was built to prevent, so there is one
// call to PublishContext in the package and it is this one.
func (s *Service) publish(ctx context.Context, build func() Event) {
	bus := s.cfg.Events
	if bus == nil {
		return
	}
	bus.PublishContext(ctx, build())
}

// issueSession opens a session for user and returns the tokens together with
// the id of the session now holding them: the reference's
// `const { sessionId } = await issueTokens(…)` (node-auth auth.router.ts:648,
// :732, :967, :1266, :1281, :1407, :1443).
//
// Eight of the dev line's twenty-six publication points put that id on the
// event, and before U18 nothing in this port needed it — newSessionTokens
// minted it, used it for the claims and dropped it. The split is the smallest
// change that exposes it: every existing caller keeps the two-value signature
// it was written against, and only the sites that publish take the third value.
//
// methods is what the opener verified, as RFC 8176 amr values in the order
// they were presented (authentication_context.go): it is required so that no
// new way of opening a session can forget to say what it proved. nil means the
// opener cannot say (IssueTokensForUser), and the tokens then carry no amr.
//
// A session whose methods include a second factor after a first one records
// its opening as MFAAt. A session whose opener said what it proved also
// records the step-up bindings of user — the row the opener verified — so
// that POST <prefix>/2fa/step-up later accepts the factors the user held now
// and no factor set since (stepUpBindings). One whose opener could not say
// records none, and never steps up.
func (s *Service) issueSession(ctx context.Context, user User, methods []string) (AuthTokens, string, error) {
	sessionID, err := newID("ses")
	if err != nil {
		return AuthTokens{}, "", err
	}
	refreshToken, refreshExp, err := s.issueToken(ctx, user, sessionID, "refresh", s.cfg.RefreshTokenTTL)
	if err != nil {
		return AuthTokens{}, "", err
	}
	// Read after the refresh token, as before amr existed, so CreatedAt never
	// precedes the refresh token's own clock reading; auth_time is CreatedAt.
	now := s.now()
	session := Session{
		ID:               sessionID,
		UserID:           user.ID,
		TenantID:         user.TenantID,
		RefreshTokenHash: hashToken(refreshToken),
		CreatedAt:        now,
		ExpiresAt:        refreshExp,
		AuthMethods:      methodsOf(methods),
	}
	if hasSecondFactor(methods) {
		mfaAt := now
		session.MFAAt = &mfaAt
	}
	if len(methods) > 0 {
		session.TOTPBinding, session.PhoneBinding = s.stepUpBindings(user)
	}
	accessToken, _, err := s.mintToken(ctx, user, sessionID, "access", s.cfg.AccessTokenTTL, sessionAuthClaims(session))
	if err != nil {
		return AuthTokens{}, "", err
	}
	_, err = s.sessions.CreateSession(ctx, session)
	if err != nil {
		return AuthTokens{}, "", err
	}
	return AuthTokens{AccessToken: accessToken, RefreshToken: refreshToken, ExpiresIn: s.cfg.AccessTokenTTL}, sessionID, nil
}

func (s *Service) newSessionTokens(ctx context.Context, user User, methods []string) (AuthTokens, error) {
	tokens, _, err := s.issueSession(ctx, user, methods)
	return tokens, err
}

// completeLocalLogin is the tail POST /login shares between its two entry
// points: it opens the session and raises identity.auth.login.success with
// `method: "local"` (node-auth auth.router.ts:649-653).
//
// The reference has one route here and this port has two methods — Login,
// which collapses a second-factor account into ErrTwoFactorRequired, and
// LoginWithChallenge, which mints the challenge the adapters answer with. Both
// arrive by the same path through loginPassword and both end with a session, so
// the publication lives in the tail they share. One helper rather than two
// copies is what keeps the dev line's single site single: neither entry point
// can drift from the other, and no caller can reach both and publish twice.
//
// login is the request of those two password logins. It is nil for Register
// and an accepted invitation, which end the same way but have just set the
// password rather than proven it. For a password login the session is kept
// only once keepPasswordSession has found the proven password still the
// account's, which it checks under Config.RevokeSessionsOnPasswordReset;
// otherwise the login is refused as loginPassword refuses one — loginFailed,
// with the address the request carried — and no success is raised.
//
// Every caller has just proven or set the password, so the session's amr is
// ["pwd"].
func (s *Service) completeLocalLogin(ctx context.Context, user User, login *LoginInput) (AuthTokens, error) {
	tokens, sessionID, err := s.issueSession(ctx, user, []string{AMRPassword})
	if err != nil {
		return AuthTokens{}, err
	}
	if login != nil {
		if err := s.keepPasswordSession(ctx, user, sessionID); err != nil {
			return AuthTokens{}, s.loginFailed(ctx, login.Email, err)
		}
	}
	s.publish(ctx, func() Event {
		return Event{
			Name:      EventAuthLoginSuccess,
			UserID:    user.ID,
			SessionID: sessionID,
			Data:      map[string]any{"method": loginMethodLocal},
		}
	})
	return tokens, nil
}

// keepPasswordSession decides, under Config.RevokeSessionsOnPasswordReset,
// whether a session just opened on the strength of a password may be handed
// out: only when the account, read again now that the session exists, still
// holds the password hash the caller proved — proven.PasswordHash, the stored
// hash the password verified against, or the one Config.PasswordVerifier's
// migration wrote in its place.
//
// It is what closes a revoking reset to a login already in flight.
// ResetPassword writes the new password and only then revokes the account's
// sessions, and a password login reads the account, compares the password —
// bcrypt, the slow step — and only then opens its session. A session opened
// after the revocation had looked was never seen by it, but the login that
// opened it reads the account here, after the password write, and finds the
// new hash; a session opened before the revocation began is one the
// revocation ends. Either way nothing opened with the old password outlives
// the reset. That holds on two things the stores owe: GetUserByID sees a
// password write that has returned (a read from a lagging replica does not),
// and the revocation reaches every session whose creation had returned when
// it began, which is UserSessionRevoker's contract and a consistent listing's.
//
// A password that has changed, and an account the store no longer has, are
// ErrInvalidCredentials, a wrong password's answer. A read that fails is an
// opaque error, the generic 500, and never a credential refusal. Either way
// the session is given up first (giveUpSession).
//
// With the option off it reads nothing and returns nil: a reset revokes no
// session there, so a login has nothing to fall behind.
func (s *Service) keepPasswordSession(ctx context.Context, proven User, sessionID string) error {
	if !s.cfg.RevokeSessionsOnPasswordReset && !s.cfg.RevokeOtherSessionsOnPasswordChange {
		return nil
	}
	current, err := s.users.GetUserByID(ctx, proven.ID, proven.TenantID)
	switch {
	case err == nil && current.PasswordHash == proven.PasswordHash:
		return nil
	case err == nil:
		s.logf("auth: login for user %q: the password changed between the comparison and the session, as a reset does; the session is given up and the login refused", proven.ID)
		err = ErrInvalidCredentials
	case errors.Is(err, ErrUserNotFound):
		err = ErrInvalidCredentials
	default:
		s.logf("auth: login for user %q: the account could not be read again once its session was open, so the session is given up and the login refused: %v", proven.ID, err)
		err = fmt.Errorf("auth: login: read the account again: %v", err)
	}
	s.giveUpSession(ctx, proven, sessionID)
	return err
}

// giveUpSession revokes a session whose tokens a refused login never handed
// out. Nothing can use it, since nobody holds its tokens; it is revoked so that
// the account's sessions are listed as they are. The revocation runs without
// ctx's cancellation, bounded by its deadline (withoutCancel), and a failure
// is logged and goes no further.
func (s *Service) giveUpSession(ctx context.Context, user User, sessionID string) {
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	if err := s.revokeSession(ctx, sessionID, user.ID, user.TenantID); err != nil && !errors.Is(err, ErrSessionNotFound) {
		s.logf("auth: session %s of user %q, opened by a login that was then refused, could not be revoked; its tokens were never handed out: %v", sessionID, user.ID, err)
	}
}

// passwordFingerprint binds a credential that carries no session to the
// password it was obtained with, under Config.RevokeSessionsOnPasswordReset:
// an HMAC under Config.Secret of user's stored password hash, the construction
// enrolmentCredential uses. It reveals nothing about the hash, and any change
// to the password changes it. label names the credential — an authorization
// code, a console token — so that a value minted for one is never another's.
func (s *Service) passwordFingerprint(label string, user User) string {
	return sign(label+"\x00"+user.PasswordHash, s.cfg.Secret)
}

// passwordFingerprintMatches reports whether credential is the fingerprint
// under label of the password user holds now. An empty credential never
// matches: nothing then says which password it was minted under.
func (s *Service) passwordFingerprintMatches(label, credential string, user User) bool {
	return credential != "" && secureEqual(credential, s.passwordFingerprint(label, user))
}

// sessionIDOf recovers the session id from an access token this service has
// just minted, for the one publication site that cannot take it from
// issueSession: Auth.OAuthComplete publishes identity.auth.oauth.success, and
// the session is opened two calls below it inside
// OAuthService.HandleCallbackWithPolicy, whose exported signature returns the
// tokens and not the id.
//
// Widening that signature would be a breaking change to an exported method for
// the benefit of one event, and threading the id through the four places it
// mints a session would spread the change across a file this PR otherwise does
// not touch. Reading it back costs one HMAC verification on a path that has
// just finished an HTTP round trip to the identity provider.
//
// An unparsable token yields the empty string rather than an error: the token
// was minted here microseconds ago, so this cannot fail for any reason the
// caller could act on, and an event with no session id is a smaller loss than a
// completed OAuth login reported as a failure.
func (s *Service) sessionIDOf(tokens AuthTokens) string {
	claims, err := s.parseToken(tokens.AccessToken, "access")
	if err != nil {
		return ""
	}
	return claims.Sid
}

// ForgotPassword mints a password-reset token for the account that holds an
// address, delivers it through Config.SendPasswordReset and, once the
// delivery has succeeded, stores its hash — or at once when no sender is
// configured, so that a caller delivering the returned token itself still can.
// An address no account holds is silence: an empty token and no error, so
// that the route answers it as it answers a known one.
//
// The send comes before the store, the reverse of the reference's order
// (auth.router.ts:784 then :787-792), because storing replaces whatever token
// the account held: with the store first, a request whose mail was then
// refused or lost — a relay's cap, a gateway that is down — killed the link
// the person had been mailed before, for a mail nobody received, and enough
// such requests kept an account out of the reset altogether. Now a failed send
// stores nothing, and the earlier link keeps working until it expires, a
// delivered one replaces it or the password is changed (ChangePassword clears
// it). What the order costs is narrower: a sender that reports a failure after
// the mail did go out (a timeout) leaves that mail's link unusable, and so does
// a store write that fails after a good send, which is reported as the store
// failure it is and logged. And a password change that lands while the mail
// is with the sender does not end this request's link, whose token is stored
// after the change's clear (see ChangePassword).
//
// Once the address has named an account, the rest — the invitation check, the
// send, the store — runs under ctx without its cancellation (withoutCancel),
// bounded by ctx's deadline when it has one. A caller that goes away mid-way
// therefore cannot split the send from the store, which would leave a mailed
// link that was never stored, nor fail the store or the invitation check,
// which would answer an error that only a known address can get: on a Go
// net/http server a client that half-closes its connection cancels the
// request context and can still read the answer. The lookup itself keeps ctx,
// since it fails alike for every address. A sender that relied on the
// cancellation to stop now stops at its own timeout or at ctx's deadline, and
// a direct caller cannot cancel a send once it has begun. Auth.ForgotPassword,
// the HTTP surface, brings that deadline forward by
// forgotPasswordAnswerHeadroom, so that the answer is written before it.
//
// An account an invitation still reserves (reservedByInvitation) is answered
// the same way, and nothing is stored or sent: the invitation is how it gets
// its password. A reset would set one and leave the address unverified, which
// the login refuses outside lazy mode, and the invitation cannot activate an
// account that has a password, so the invitee would be locked out of both.
// See invitation.go.
func (s *Service) ForgotPassword(ctx context.Context, in ForgotPasswordInput) (string, error) {
	in.Email = normalizeEmail(in.Email)
	user, err := s.users.GetUserByEmail(ctx, in.Email, in.TenantID)
	if err != nil {
		return "", nil
	}
	// From here on the request names an account, and nothing the caller does
	// may change what happens to it; see the doc comment.
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	reserved, err := s.reservedByInvitation(ctx, user)
	if err != nil {
		return "", err
	}
	if reserved {
		return "", nil
	}
	ps, ok := s.users.(UserPasswordStore)
	if !ok {
		return "", ErrFeatureNotSupported
	}
	resetToken, err := randomToken(32)
	if err != nil {
		return "", err
	}
	expiresAt := s.now().Add(s.cfg.ResetTokenTTL)
	// Send first, then store; see the doc comment for why. A delivery failure
	// is reported to the caller with nothing stored; Auth.ForgotPassword is
	// where the HTTP surface decides not to let it change the answer.
	if err := s.deliverPasswordReset(ctx, user, resetToken, expiresAt, in.LinkBase, in.Lang); err != nil {
		return "", err
	}
	if err := ps.UpdateResetToken(ctx, user.ID, user.TenantID, hashToken(resetToken), expiresAt); err != nil {
		if s.cfg.SendPasswordReset != nil {
			// The address stays out of the log, as on the delivery failure's
			// line: the route's job is not to say who is registered.
			s.logf("auth: a password reset was delivered but its token could not be stored, so the link it carries will not work: %v", err)
		}
		return "", err
	}
	return resetToken, nil
}

// withoutCancel is ctx without its cancellation and with its deadline, if it
// has one: what a step runs under when a caller that goes away must not cut
// it short. The values ctx carries — the template store, the event context —
// come along. The returned cancel releases the deadline's timer.
func withoutCancel(ctx context.Context) (context.Context, context.CancelFunc) {
	detached := context.WithoutCancel(ctx)
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithDeadline(detached, deadline)
	}
	return detached, func() {}
}

// ResetPassword sets a new password with a token ForgotPassword minted, and
// clears the token. Under Config.RevokeSessionsOnPasswordReset it also revokes
// every live session the account holds, after the password is written and
// before the token is cleared; see revokeSessionsAfterReset.
//
// A token for an account an invitation still reserves is refused as an invalid
// one, whatever minted it. ForgotPassword mints none for such an account, but
// one minted while the account's only invitation was being accepted — consumed,
// and then handed back because the acceptance failed — would otherwise set a
// password the invitation can no longer replace on an address still
// unverified. See reservedByInvitation.
//
// Once the new password is written, the token is cleared without ctx's
// cancellation, bounded by its deadline (clearSpentResetToken): a caller that
// goes away then cannot leave the spent link able to set the password again.
// A clear that fails still fails the reset, though the password has changed.
func (s *Service) ResetPassword(ctx context.Context, in ResetPasswordInput) error {
	if len(in.NewPassword) < s.cfg.MinPasswordLen {
		return ErrWeakPassword
	}
	ps, ok := s.users.(UserPasswordStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	user, err := ps.GetUserByResetTokenHash(ctx, hashToken(in.Token))
	if err != nil || user.ResetTokenExpiresAt == nil || s.now().After(user.ResetTokenExpiresAt.Add(s.cfg.ClockSkew)) {
		return ErrInvalidToken
	}
	reserved, err := s.reservedByInvitation(ctx, user)
	if err != nil {
		return err
	}
	if reserved {
		return ErrInvalidToken
	}
	pwHash, err := hashPassword(in.NewPassword, s.cfg.BcryptCost)
	if err != nil {
		return err
	}
	if err := ps.UpdatePassword(ctx, user.ID, user.TenantID, pwHash); err != nil {
		return err
	}
	// Before the token is cleared, so that a store keeping the token until then
	// lets the same link run both again. After the write, because the write is
	// what a password login already in flight is checked against: one that
	// proved the old password and opens its session after the revocation has
	// looked reads the account again once that session exists, finds this
	// password and gives the session up (keepPasswordSession). The revocation
	// itself ends only the sessions whose creation had returned when it began.
	if s.cfg.RevokeSessionsOnPasswordReset {
		err := s.revokeSessionsAfterReset(ctx, user)
		// Also after a failure, which may have ended some of them: only the
		// sessions the store reports revoked are named.
		s.announceRevokedSessionsOf(ctx, user, SessionRevokedByPasswordReset)
		if err != nil {
			return err
		}
	}
	// Nothing is published here about the password, deliberately. POST /reset-password changes a
	// password exactly as POST /change-password does and raises no event in
	// either tree, where the authenticated route raises
	// identity.user.password.changed (node-auth auth.router.ts:1030 against the
	// reset route at :893-916, which has no publishRouterEvent call). The
	// asymmetry is the reference's; adding the obvious publication here is the
	// step that turns a port into a fork, and the conformance test in
	// event_publication_test.go has no site for it.
	return s.clearSpentResetToken(ctx, ps, user)
}

// revokeSessionsAfterReset revokes every live session user holds: the half of
// ResetPassword that Config.RevokeSessionsOnPasswordReset adds.
//
// A store that implements UserSessionRevoker is asked to do it in one call,
// whose contract is that every session is revoked; its failure is the reset's,
// as below. Otherwise the account's sessions are listed
// (SessionAdminStore.ListSessionsForUser) and revoked one by one, which is
// exactly as complete as the listing: a store whose listing refuses past a cap
// fails every reset of an account over it, with nothing revoked, and one that
// lists from an eventually consistent index may leave out a session opened just
// before the reset. Such a store implements UserSessionRevoker.
//
// On the listing path, a session already revoked is left alone — revoking it
// again would relabel the earlier revocation on a store that records why — and
// so is one whose listed expiry has passed, which can neither refresh nor pass
// the all-calls check; one listed with no expiry at all is revoked. One the
// store no longer has when its turn comes (ErrSessionNotFound) is gone, which
// is what was wanted. Every other session is tried even after one fails, so a
// store that refuses one revocation still ends all the others.
//
// The error it returns is deliberately opaque — the store's errors are
// formatted, not wrapped — because it reaches ResetPasswordHTTPError, whose
// sentinels name the token and the password: a session store whose error
// wrapped ErrInvalidToken would otherwise answer "Invalid reset token" for a
// reset that has already changed the password. It maps to the generic 500,
// and the line written through Config.Logger is where an operator reads which
// account and what failed.
//
// It runs without ctx's cancellation, bounded by ctx's deadline
// (withoutCancel). The password has been written by then, and a caller that
// goes away — on a Go net/http server, a client that half-closes its
// connection cancels the request context — would otherwise stop the
// revocation of a store that honours its context, leaving every session alive
// behind a 500 nobody reads.
func (s *Service) revokeSessionsAfterReset(ctx context.Context, user User) error {
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	if bulk, ok := s.sessions.(UserSessionRevoker); ok {
		if err := bulk.RevokeSessionsForUser(ctx, user.ID, user.TenantID); err != nil {
			s.logf("auth: password reset for user %q: the password was changed, but its sessions could not be revoked and may still work: %v", user.ID, err)
			return fmt.Errorf("auth: password reset: revoke sessions: %v", err)
		}
		return nil
	}
	return s.revokeListedSessions(ctx, user, "password reset", "")
}

// revokeOtherSessionsAfterChange is revokeSessionsAfterReset for
// Config.RevokeOtherSessionsOnPasswordChange: every live session of user but
// keep, through OtherSessionsRevoker when the store implements it and through
// the listing otherwise, with the same opaque error and the same detachment
// from the caller's cancellation.
func (s *Service) revokeOtherSessionsAfterChange(ctx context.Context, user User, keep string) error {
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	if bulk, ok := s.sessions.(OtherSessionsRevoker); ok {
		if err := bulk.RevokeOtherSessionsForUser(ctx, user.ID, user.TenantID, keep); err != nil {
			s.logf("auth: password change for user %q: the password was changed, but its other sessions could not be revoked and may still work: %v", user.ID, err)
			return fmt.Errorf("auth: password change: revoke sessions: %v", err)
		}
		return nil
	}
	return s.revokeListedSessions(ctx, user, "password change", keep)
}

// revokeListedSessions revokes one by one the live sessions the store lists for
// user, keep excepted. act names the caller in the log and in the error. See
// revokeSessionsAfterReset for what is skipped and why the error is opaque.
func (s *Service) revokeListedSessions(ctx context.Context, user User, act, keep string) error {
	store, ok := s.sessions.(SessionAdminStore)
	if !ok {
		// NewService refuses the option without either interface, so this is
		// a Service assembled some other way; fail as the store failing would.
		return fmt.Errorf("auth: %s: the session store cannot list sessions, so none was revoked", act)
	}
	sessions, err := store.ListSessionsForUser(ctx, user.ID, user.TenantID)
	if err != nil {
		s.logf("auth: %s for user %q: the password was changed, but its sessions could not be listed and none was revoked: %v", act, user.ID, err)
		return fmt.Errorf("auth: %s: list sessions: %v", act, err)
	}
	now := s.now()
	var failed []error
	for _, session := range sessions {
		// An expiry the listing does not carry is not one in the past: skipping
		// on it would let a store that lists sessions without their expiry
		// answer every reset with all of them alive.
		expired := !session.ExpiresAt.IsZero() && now.After(session.ExpiresAt.Add(s.cfg.ClockSkew))
		if session.RevokedAt != nil || expired || (keep != "" && session.ID == keep) {
			continue
		}
		if err := store.RevokeSessionByID(ctx, session.ID); err != nil && !errors.Is(err, ErrSessionNotFound) {
			failed = append(failed, fmt.Errorf("session %s: %v", session.ID, err))
		}
	}
	if len(failed) > 0 {
		joined := errors.Join(failed...)
		s.logf("auth: %s for user %q: the password was changed, but %d session(s) could not be revoked and still work: %v", act, user.ID, len(failed), joined)
		return fmt.Errorf("auth: %s: revoke sessions: %v", act, joined)
	}
	return nil
}

// ChangePassword replaces a user's password, or sets the first one of an
// account that has none — the reference's POST /change-password
// (awesome-node-auth v1.10.8 auth.router.ts:1465-1500), in its order:
//
//  1. the user is looked up; a missing one is ErrUserNotFound, the
//     reference's 404, and any other store failure is an opaque error, its
//     500 (#31);
//  2. an empty NewPassword is ErrNewPasswordRequired, whatever the account;
//  3. an account that has a password must present it, and an empty or wrong
//     CurrentPassword is ErrInvalidCredentials. "Has a password" is what
//     POST /login would check: a stored hash, compared locally and then — when
//     it does not verify — through Config.PasswordVerifier, exactly as
//     loginPassword does, migration included; and, when a verifier is
//     configured, an account with no stored hash too, because its credential
//     may live behind the verifier (a row not migrated yet, or one the
//     verifier keeps owning with migrated=false). Only an account with no
//     stored hash on a deployment with no verifier is passwordless — OAuth-only,
//     magic-link-only — and it skips the comparison and sets its first password
//     with NewPassword alone, because the reference's compare sits inside
//     `if (user.password)`. Its CurrentPassword is then ignored, not compared;
//  4. the port's password policy, which the reference does not have (the
//     password-policy-on-reset-and-change deviation): a NewPassword shorter
//     than Config.MinPasswordLen is ErrWeakPassword. It runs last so that it
//     never outranks an answer the reference gives.
//
// The passwordless case of step 3 is a posture, and it is the reference's:
// whoever holds a valid access token of a passwordless account can give that
// account a password. A caller that wants a stronger proof for that case has to
// ask for it before calling here (#30). The decision reads the stored hash, so
// the UserStore must return PasswordHash from GetUserByID; a store that leaves
// it out makes every account look passwordless.
//
// Once the new password is written, the account's reset token is cleared
// (ClearResetToken), which the reference does not do: a reset link whose
// token was stored before the change no longer sets a password after it (the
// change-password-ends-the-reset-link deviation). ForgotPassword stores a
// token only once its mail went out, so asking again no longer cuts off a link
// whose mail could not be delivered; changing the password does, whether or
// not a mail can be delivered. The clear runs without the caller's
// cancellation, since the password it follows has already changed, and a
// failed clear does not fail the change: it is logged, and the link lives out
// Config.ResetTokenTTL.
//
// The same order leaves one link the change does not end: a ForgotPassword
// whose mail is still with the sender when the change lands stores its token
// after the clear, and that link works like any other until it is used,
// expires, a delivered request replaces it or the password changes again. The
// window is the sender's answer time, and the link goes to the account's own
// address, whose holder can ask for a new one after the change anyway.
// Closing it would take a token write conditional on the password being
// unchanged, which UserPasswordStore does not offer.
//
// Under Config.RevokeOtherSessionsOnPasswordChange the account's sessions other
// than in.SessionID end once the password is written; off, the default, every
// session stays alive.
func (s *Service) ChangePassword(ctx context.Context, in ChangePasswordInput) error {
	user, err := s.users.GetUserByID(ctx, in.UserID, in.TenantID)
	if err != nil {
		return userLookupError(err)
	}
	if in.NewPassword == "" {
		return ErrNewPasswordRequired
	}
	if user.PasswordHash != "" || s.cfg.PasswordVerifier != nil {
		if in.CurrentPassword == "" {
			return ErrInvalidCredentials
		}
		if !verifyPassword(in.CurrentPassword, user.PasswordHash) {
			if _, err := s.verifyThroughPasswordVerifier(ctx, user, in.CurrentPassword); err != nil {
				return err
			}
		}
	}
	if len(in.NewPassword) < s.cfg.MinPasswordLen {
		return ErrWeakPassword
	}
	ps, ok := s.users.(UserPasswordStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	pwHash, err := hashPassword(in.NewPassword, s.cfg.BcryptCost)
	if err != nil {
		return err
	}
	if err := ps.UpdatePassword(ctx, user.ID, user.TenantID, pwHash); err != nil {
		return err
	}
	s.clearResetTokenAfterChange(ctx, ps, user)
	// node-auth auth.router.ts:1030, straight after the store write and before
	// the 200. The user id and nothing else: the dev line puts neither the
	// address nor any indication of what the password was on the payload.
	s.publish(ctx, func() Event {
		return Event{Name: EventUserPasswordChanged, UserID: user.ID}
	})
	if !s.cfg.RevokeOtherSessionsOnPasswordChange {
		return nil
	}
	// After the event: the password has changed whatever comes of this.
	err = s.revokeOtherSessionsAfterChange(ctx, user, strings.TrimSpace(in.SessionID))
	s.announceRevokedSessionsOf(ctx, user, SessionRevokedByPasswordChange)
	return err
}

// SessionIDOfAccessToken returns the session an access token belongs to, its
// sid claim, and "" for a token that does not verify or names none. It reads no
// store: whether the session is still alive is VerifyAccess's question.
func (s *Service) SessionIDOfAccessToken(accessToken string) string {
	claims, _, err := s.accessTokenPayload(accessToken)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(claims.Sid)
}

// SessionIDOfAccessToken is Service.SessionIDOfAccessToken.
func (a *Auth) SessionIDOfAccessToken(accessToken string) string {
	return a.service.SessionIDOfAccessToken(accessToken)
}

// clearResetTokenAfterChange clears the reset token of an account whose
// password ChangePassword has just written; see its doc comment. The password
// has changed by now, so neither the caller going away nor the store failing
// may turn the change into an error: the clear runs without ctx's
// cancellation, and a failure is logged — naming the user, as the route is
// authenticated — and otherwise ignored.
func (s *Service) clearResetTokenAfterChange(ctx context.Context, ps UserPasswordStore, user User) {
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	if err := ps.ClearResetToken(ctx, user.ID, user.TenantID); err != nil {
		s.logf("auth: the password of user %q was changed, but its reset token could not be cleared, so a reset link mailed before the change works until it expires: %v", user.ID, err)
	}
}

// clearSpentResetToken clears the token ResetPassword has just set a password
// with. The password has changed by then, so the clear runs without ctx's
// cancellation, bounded by its deadline, as clearResetTokenAfterChange does:
// on a Go net/http server a client that half-closes its connection cancels the
// request context, and a clear cut short there — by a store that honours its
// context — left the spent link able to set the password again until it
// expired. Its error is still the reset's, as it was before.
func (s *Service) clearSpentResetToken(ctx context.Context, ps UserPasswordStore, user User) error {
	ctx, cancel := withoutCancel(ctx)
	defer cancel()
	return ps.ClearResetToken(ctx, user.ID, user.TenantID)
}

// SendMagicLink mints a magic link, stores its hash and delivers it through
// Config.SendMagicLink.
//
// The returned plaintext token is redundant for an HTTP caller — the routes
// answer {"success":true} and drop it — and is kept for a direct caller that
// delivers the link itself, and for tests.
func (s *Service) SendMagicLink(ctx context.Context, in MagicLinkSendInput) (string, error) {
	ms, ok := s.users.(MagicLinkStore)
	if !ok {
		return "", ErrFeatureNotSupported
	}
	// Before the lookup, exactly as the reference orders it
	// (magic-link.strategy.ts:12-14 precedes :15). The ordering is visible: a
	// deployment that cannot send mail answers 500 even for an address it does
	// not have, so the not-configured failure outranks the anti-enumeration
	// silence below rather than hiding behind it.
	if s.cfg.SendMagicLink == nil {
		return "", ErrEmailNotConfigured
	}
	in.Email = normalizeEmail(in.Email)
	user, err := s.users.GetUserByEmail(ctx, in.Email, in.TenantID)
	if err != nil {
		return "", nil
	}
	magicToken, err := randomToken(32)
	if err != nil {
		return "", err
	}
	expiresAt := s.now().Add(s.cfg.MagicLinkTTL)
	if err := ms.UpdateMagicLinkToken(ctx, user.ID, user.TenantID, hashToken(magicToken), expiresAt); err != nil {
		return "", err
	}
	// Store first, then send — the reference's order (:22 then :28-33). A send
	// that fails leaves a stored token nobody received, which is harmless: it is
	// unguessable and expires on its own. Sending first would risk the opposite,
	// a delivered link the store never learned about.
	//
	// LinkBase and Lang are the request's: LinkBase copied through untouched,
	// as the reference hands the strategy its siteUrlOverride as built
	// (auth.router.ts:1104/1114 → magic-link.strategy.ts:25-29), and Lang
	// through Config.EmailLangs, untouched too when it lists no language.
	if err := s.cfg.SendMagicLink(s.senderContext(ctx), MagicLinkDelivery{
		UserID:    user.ID,
		TenantID:  user.TenantID,
		Email:     user.Email,
		Token:     magicToken,
		ExpiresAt: expiresAt,
		LinkBase:  in.LinkBase,
		Lang:      s.cfg.emailLang(in.Lang),
	}); err != nil {
		return "", fmt.Errorf("auth: deliver magic link: %w", err)
	}
	return magicToken, nil
}

// VerifyMagicLink is the passwordless login: it consumes the link, marks the
// owner's address verified, and opens a session for them — the reference's
// mode='login' branch of POST /magic-link/verify (awesome-node-auth v1.10.8
// auth.router.ts:1756-1767).
//
// The email-verification side effect belongs to this wrapper and to nothing
// else. The reference applies it in the router's login branch only
// (:1758-1761); its 2fa branch (:1727-1754) has no such call, because a second
// factor is not proof of address ownership. ConsumeMagicLink therefore never
// applies it, and VerifyMagicLinkForUser — the second-factor wrapper — does not
// either.
//
// A caller that has to decide something after learning who the link belongs to
// uses ConsumeMagicLink and then CompleteMagicLinkLogin instead.
func (s *Service) VerifyMagicLink(ctx context.Context, in MagicLinkVerifyInput) (User, AuthTokens, error) {
	user, err := s.ConsumeMagicLink(ctx, in)
	if err != nil {
		return User{}, AuthTokens{}, err
	}
	if !user.IsEmailVerified {
		if evs, ok := s.users.(EmailVerificationStore); ok {
			_ = evs.MarkEmailVerified(ctx, user.ID, user.TenantID, true)
		}
		user.IsEmailVerified = true
	}
	tokens, err := s.completeMagicLinkLogin(ctx, user, []string{AMREmail})
	if err != nil {
		return User{}, AuthTokens{}, err
	}
	return user, tokens, nil
}

// ConsumeMagicLink verifies a magic link and burns it, and does nothing else:
// no session, no token, no event, and no change to the user's email-verified
// flag. It answers the link's owner, so the caller can decide what to do with
// them — refuse, gate on tenant membership or a risk score, ask for another
// factor — before anything exists in the store. CompleteMagicLinkLogin is the
// call that issues the session once the caller has decided to.
//
// This is the reference's magicLinkStrategy.verify
// (awesome-node-auth v1.10.8 magic-link.strategy.ts:36-52), which the router
// calls before it compares identities and before it reaches issueTokens
// (auth.router.ts:1741-1747). The link is single-use from here on whatever the
// caller decides next, as in the reference, which clears it inside verify
// (:50): a refused request still costs the link.
//
// An unknown link and an expired one both answer ErrInvalidToken; see
// HTTPErrInvalidMagicLink for the reference's split between the two. A store
// that cannot hold magic links answers ErrFeatureNotSupported.
func (s *Service) ConsumeMagicLink(ctx context.Context, in MagicLinkVerifyInput) (User, error) {
	ms, ok := s.users.(MagicLinkStore)
	if !ok {
		return User{}, ErrFeatureNotSupported
	}
	user, err := ms.GetUserByMagicLinkTokenHash(ctx, hashToken(in.Token))
	if err != nil || user.MagicLinkTokenExpiresAt == nil || s.now().After(user.MagicLinkTokenExpiresAt.Add(s.cfg.ClockSkew)) {
		return User{}, ErrInvalidToken
	}
	if err := ms.ClearMagicLinkToken(ctx, user.ID, user.TenantID); err != nil {
		return User{}, err
	}
	return user, nil
}

// CompleteMagicLinkLogin opens a session for a user whose magic link the caller
// has already consumed with ConsumeMagicLink, and raises
// identity.auth.login.success with `method: "magic-link"` — the reference's
// issueTokens and publish that close both branches of POST /magic-link/verify
// (awesome-node-auth v1.10.8 auth.router.ts:1747-1752 and :1762-1767).
//
// It checks nothing about user: the proof is the link ConsumeMagicLink burned,
// and the decision to honour it is the caller's. Pass the User that
// ConsumeMagicLink returned, not one looked up some other way. It does not mark
// the address verified; VerifyMagicLink does that for the login path.
//
// The session's amr is ["email"]: the link is the login.
func (s *Service) CompleteMagicLinkLogin(ctx context.Context, user User) (AuthTokens, error) {
	return s.completeMagicLinkLogin(ctx, user, []string{AMREmail})
}

// completeMagicLinkLogin is CompleteMagicLinkLogin with the session's methods:
// ["email"] for the login, the challenge's first factor then "email" for the
// step-up branch (VerifyMagicLinkForUser).
func (s *Service) completeMagicLinkLogin(ctx context.Context, user User, methods []string) (AuthTokens, error) {
	tokens, sessionID, err := s.issueSession(ctx, user, methods)
	if err != nil {
		return AuthTokens{}, err
	}
	// node-auth auth.router.ts:1267 and :1282 — two publication points, one
	// here. The dev line writes POST /magic-link/verify as two branches of one
	// route, the step-up branch that checks the temp token and the direct-login
	// branch that does not, and each ends with its own issueTokens and its own
	// publish; the two payloads are identical, `method: "magic-link"` and no
	// per-branch key. This port has those branches as VerifyMagicLink and
	// VerifyMagicLinkForUser, and both end here, so one publication covers both.
	//
	// It is deliberately not `magic-link-2fa` for the step-up branch. Both dev
	// line sites write the same literal, and a subscriber that needed to tell
	// the two apart would have no way to in the reference either.
	s.publish(ctx, func() Event {
		return Event{
			Name:      EventAuthLoginSuccess,
			UserID:    user.ID,
			SessionID: sessionID,
			Data:      map[string]any{"method": loginMethodMagicLink},
		}
	})
	return tokens, nil
}

// SendSMSCode mints a one-time code, stores its hash and delivers it through
// Config.SendSMSCode. See SendMagicLink on the returned plaintext.
//
// The HTTP routes refuse an unconfigured deployment before they reach this call
// (Auth.SMSConfigured), because the reference checks config.sms at the top of
// the route rather than in the strategy. This check is what protects a direct
// caller, and it is why a handler that skipped the precheck still cannot store a
// code nobody can deliver.
func (s *Service) SendSMSCode(ctx context.Context, in SMSCodeSendInput) (string, error) {
	ss, ok := s.users.(SMSStore)
	if !ok {
		return "", ErrFeatureNotSupported
	}
	if s.cfg.SendSMSCode == nil {
		return "", ErrSMSNotConfigured
	}
	user, err := s.resolveUser(ctx, in.UserID, in.Email, in.TenantID)
	if err != nil || user.PhoneNumber == "" {
		return "", nil
	}
	return s.sendSMSCodeTo(ctx, ss, user, "")
}

// sendSMSCodeTo is SendSMSCode for a user already resolved: it mints the code,
// stores its hash (smsCodeHash under scope) with the SMSCodeTTL expiry and
// delivers it to user.PhoneNumber through Config.SendSMSCode, which the caller
// has checked is set. POST <prefix>/2fa/step-up sends through it, scoped to the
// session, to the number it has just checked against the session's binding.
func (s *Service) sendSMSCodeTo(ctx context.Context, ss SMSStore, user User, scope string) (string, error) {
	code, err := randomNumericCode(6)
	if err != nil {
		return "", err
	}
	expiresAt := s.now().Add(s.cfg.SMSCodeTTL)
	if err := ss.UpdateSMSCode(ctx, user.ID, user.TenantID, smsCodeHash(scope, code), expiresAt); err != nil {
		return "", err
	}
	if err := s.cfg.SendSMSCode(ctx, SMSCodeDelivery{
		UserID:    user.ID,
		TenantID:  user.TenantID,
		Phone:     user.PhoneNumber,
		Code:      code,
		ExpiresAt: expiresAt,
	}); err != nil {
		return "", fmt.Errorf("auth: deliver sms code: %w", err)
	}
	return code, nil
}

func (s *Service) VerifySMSCode(ctx context.Context, in SMSCodeVerifyInput) (User, AuthTokens, error) {
	return s.verifySMSCode(ctx, in, []string{AMRSMS})
}

// CompleteSMSChallenge spends an SMS code against a verified step-up token's
// subject and opens the session: POST <prefix>/sms/verify in mode "2fa". The
// session's amr is the subject's first factor followed by AMRSMS — ["pwd","sms"]
// after a password login. As with CompleteTOTPChallenge, the first factor can
// only come from a subject Service.VerifyTempToken returned.
func (s *Service) CompleteSMSChallenge(ctx context.Context, subject TempTokenSubject, code string) (User, AuthTokens, error) {
	in := SMSCodeVerifyInput{UserID: subject.UserID, TenantID: subject.TenantID, Code: code}
	return s.verifySMSCode(ctx, in, withMethod(subject.AuthMethods, AMRSMS))
}

func (s *Service) verifySMSCode(ctx context.Context, in SMSCodeVerifyInput, amr []string) (User, AuthTokens, error) {
	ss, ok := s.users.(SMSStore)
	if !ok {
		return User{}, AuthTokens{}, ErrFeatureNotSupported
	}
	user, err := s.resolveUser(ctx, in.UserID, in.Email, in.TenantID)
	if err != nil {
		return User{}, AuthTokens{}, ErrInvalidCredentials
	}
	matched, err := s.consumeSMSCode(ctx, ss, user, in.Code)
	if err != nil {
		return User{}, AuthTokens{}, err
	}
	tokens, sessionID, err := s.issueSession(ctx, matched, amr)
	if err != nil {
		return User{}, AuthTokens{}, err
	}
	// node-auth auth.router.ts:1408. As with magic-link, POST /sms/verify has a
	// step-up mode and a direct mode there and one publish serves the tail both
	// reach, with `method: "sms"` either way.
	s.publish(ctx, func() Event {
		return Event{
			Name:      EventAuthLoginSuccess,
			UserID:    matched.ID,
			SessionID: sessionID,
			Data:      map[string]any{"method": loginMethodSMS},
		}
	})
	return matched, tokens, nil
}

// consumeSMSCode checks a code sent by SendSMSCode against the user's stored
// hash and expiry, and clears it on a match: single use.
func (s *Service) consumeSMSCode(ctx context.Context, ss SMSStore, user User, code string) (User, error) {
	return s.consumeScopedSMSCode(ctx, ss, user, "", code)
}

// smsCodeHash is the hash an SMS code is stored under. The login and
// second-factor routes store hashToken(code) (scope ""); the session step-up
// stores it under a scope naming its session (stepUpSMSScope), so that a code
// one of them sent is never accepted by the other, nor by another session.
func smsCodeHash(scope, code string) string {
	if scope == "" {
		return hashToken(code)
	}
	return hashToken(scope + code)
}

// consumeScopedSMSCode is consumeSMSCode for a code stored under scope.
func (s *Service) consumeScopedSMSCode(ctx context.Context, ss SMSStore, user User, scope, code string) (User, error) {
	matched, err := ss.GetUserBySMSCodeHash(ctx, user.ID, user.TenantID, smsCodeHash(scope, code))
	if err != nil || matched.SMSCodeExpiresAt == nil || s.now().After(matched.SMSCodeExpiresAt.Add(s.cfg.ClockSkew)) {
		return User{}, ErrInvalidCode
	}
	if err := ss.ClearSMSCode(ctx, matched.ID, matched.TenantID); err != nil {
		return User{}, err
	}
	return matched, nil
}

func (s *Service) SendVerificationEmailToken(ctx context.Context, in EmailVerificationInput) (string, error) {
	evs, ok := s.users.(EmailVerificationStore)
	if !ok {
		return "", ErrFeatureNotSupported
	}
	user, err := s.users.GetUserByID(ctx, in.UserID, in.TenantID)
	if err != nil {
		return "", userLookupError(err)
	}
	if user.IsEmailVerified {
		return "", nil
	}
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	expiresAt := s.now().Add(s.cfg.EmailVerificationTTL)
	if err := evs.UpdateEmailVerificationToken(ctx, user.ID, user.TenantID, hashToken(token), expiresAt); err != nil {
		return "", err
	}
	// Store first, then send (auth.router.ts:953 then :956-961). A failed send
	// yields the reference's generic 500 and leaves the token stored.
	if err := s.deliverEmailVerification(ctx, user, token, expiresAt, in.LinkBase, in.Lang); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) VerifyEmail(ctx context.Context, in VerifyEmailInput) error {
	evs, ok := s.users.(EmailVerificationStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	user, err := evs.GetUserByEmailVerificationTokenHash(ctx, hashToken(in.Token))
	if err != nil || user.EmailVerificationTokenExpiry == nil || s.now().After(user.EmailVerificationTokenExpiry.Add(s.cfg.ClockSkew)) {
		return ErrInvalidToken
	}
	if err := evs.MarkEmailVerified(ctx, user.ID, user.TenantID, true); err != nil {
		return err
	}
	if err := evs.ClearEmailVerificationToken(ctx, user.ID, user.TenantID); err != nil {
		return err
	}
	// node-auth auth.router.ts:1096, after both writes: the flag is set and the
	// token cleared before the event says the address is verified.
	//
	// The other place this port marks an address verified raises nothing, and
	// that is the dev line's shape too: the first magic-link login verifies the
	// address as a side effect (VerifyMagicLink above, node-auth
	// auth.router.ts:1277-1280) and publishes only the login.
	s.publish(ctx, func() Event {
		return Event{Name: EventUserEmailVerified, UserID: user.ID}
	})
	return nil
}

// RequestEmailChange mints an email-change token for the user and mails it to
// the new address. It refuses a store that cannot hold a pending change
// (ErrFeatureNotSupported), an address already in use (ErrUserExists) and a
// user the store no longer has (ErrUserNotFound), before anything is stored.
//
// It does not refuse an account with no password; Auth.RequestEmailChange,
// the HTTP surface, does, as the reference's route does.
func (s *Service) RequestEmailChange(ctx context.Context, in ChangeEmailRequestInput) (string, error) {
	return s.requestEmailChange(ctx, in, false)
}

// requestEmailChange is RequestEmailChange with the reference's
// PASSWORD_REQUIRED guard as an option. With requirePassword the refusals come
// in the reference's order (awesome-node-auth v1.10.8 auth.router.ts:1575-1601):
// the store capability, the address in use (409), the missing user (404), and
// then an account whose only credential is the address itself
// (ErrPasswordRequired, 403) — all four before anything is stored.
func (s *Service) requestEmailChange(ctx context.Context, in ChangeEmailRequestInput, requirePassword bool) (string, error) {
	ecs, ok := s.users.(EmailChangeStore)
	if !ok {
		return "", ErrFeatureNotSupported
	}
	in.NewEmail = normalizeEmail(in.NewEmail)
	if _, err := s.users.GetUserByEmail(ctx, in.NewEmail, in.TenantID); err == nil {
		return "", ErrUserExists
	}
	user, err := s.users.GetUserByID(ctx, in.UserID, in.TenantID)
	if err != nil {
		return "", userLookupError(err)
	}
	if requirePassword && user.PasswordHash == "" {
		return "", ErrPasswordRequired
	}
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	expiresAt := s.now().Add(s.cfg.EmailChangeTTL)
	if err := ecs.UpdateEmailChangeToken(ctx, user.ID, user.TenantID, in.NewEmail, hashToken(token), expiresAt); err != nil {
		return "", err
	}
	// Store first, then send, and send to the *new* address: this mail verifies
	// that the new mailbox exists (auth.router.ts:1024 then :1027-1032, which mails
	// newEmail). The notice the reference sends to the old address happens on
	// /change-email/confirm — see ConfirmEmailChange.
	if err := s.deliverEmailChange(ctx, user, in.NewEmail, token, expiresAt, in.LinkBase, in.Lang); err != nil {
		return "", err
	}
	return token, nil
}

// ConfirmEmailChange spends an email-change token: the pending address becomes
// the account's, the token is cleared, and then the OLD address is sent the
// email-changed notice through Config.SendEmailChanged — the reference's order
// (auth.router.ts:1056-1066: oldEmail and newEmail read off the user,
// updateEmail, updateEmailChangeToken(null…), then sendEmailChanged(oldEmail,
// newEmail)).
//
// A failing notice is returned as an error, joined to ErrDeliveryFailed, with
// the change already applied. That is the reference's behaviour, reproduced
// rather than softened: its sendEmailChanged call is inside the route's try
// block, so a throwing mailer reaches handleError and the route answers the
// generic 500 for a change that has been committed (:1068-1069). Nothing is
// rolled back, in either port — the token is spent and the address has moved.
func (s *Service) ConfirmEmailChange(ctx context.Context, in ConfirmEmailChangeInput) error {
	ecs, ok := s.users.(EmailChangeStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	user, err := ecs.GetUserByEmailChangeTokenHash(ctx, hashToken(in.Token))
	if err != nil || user.EmailChangeTokenExpiry == nil || s.now().After(user.EmailChangeTokenExpiry.Add(s.cfg.ClockSkew)) {
		return ErrInvalidToken
	}
	// Read before the store moves them (auth.router.ts:1056-1057).
	oldEmail, newEmail := user.Email, user.PendingEmail
	if err := ecs.ApplyEmailChange(ctx, user.ID, user.TenantID); err != nil {
		return err
	}
	if err := ecs.ClearEmailChangeToken(ctx, user.ID, user.TenantID); err != nil {
		return err
	}
	if err := s.deliverEmailChanged(ctx, user, oldEmail, newEmail, in.Lang); err != nil {
		return err
	}
	// node-auth auth.router.ts:1175, and the order is the dev line's: the notice
	// to the old address is sent first and the event is raised only if it went
	// (:1168-1174 precedes the publish). A mailer that throws there reaches the
	// route's catch with the address already moved and the token already spent,
	// so the change is applied and nothing is published — which is the behaviour
	// ConfirmEmailChange's own doc comment already describes for the 500.
	s.publish(ctx, func() Event {
		return Event{
			Name:   EventUserEmailChanged,
			UserID: user.ID,
			Data:   map[string]any{"oldEmail": oldEmail, "newEmail": newEmail},
		}
	})
	return nil
}

func (s *Service) SetupTOTP(ctx context.Context, userID, tenantID string) (string, error) {
	_, err := s.users.GetUserByID(ctx, userID, tenantID)
	if err != nil {
		return "", ErrInvalidCredentials
	}
	return generateTOTPSecret()
}

func (s *Service) VerifyTOTPSetup(ctx context.Context, userID, tenantID, secret, code string) error {
	ts, ok := s.users.(TOTPStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	if !validateTOTPCode(secret, code, s.now()) {
		return ErrInvalidCode
	}
	if err := ts.UpdateTOTPSecret(ctx, userID, tenantID, secret, true); err != nil {
		return err
	}
	// node-auth auth.router.ts:943, once the secret is confirmed and stored.
	// POST /2fa/setup, which only mints a candidate secret, publishes nothing in
	// either tree: enrolment is not enabled until a code verifies against it.
	s.publish(ctx, func() Event {
		return Event{Name: EventUser2FAEnabled, UserID: userID}
	})
	return nil
}

// VerifyTOTP spends a TOTP code for userID and opens a session whose amr is
// ["otp"]: called directly it knows no first factor. POST <prefix>/2fa/verify
// calls CompleteTOTPChallenge, which records the challenge's first factor too.
func (s *Service) VerifyTOTP(ctx context.Context, userID, tenantID, code string) (User, AuthTokens, error) {
	return s.verifyTOTP(ctx, userID, tenantID, code, []string{AMROTP})
}

func (s *Service) verifyTOTP(ctx context.Context, userID, tenantID, code string, methods []string) (User, AuthTokens, error) {
	user, err := s.users.GetUserByID(ctx, userID, tenantID)
	if err != nil || !user.IsTOTPEnabled || user.TOTPSecret == "" {
		return User{}, AuthTokens{}, ErrInvalidCredentials
	}
	if !validateTOTPCode(user.TOTPSecret, code, s.now()) {
		return User{}, AuthTokens{}, ErrInvalidCode
	}
	tokens, sessionID, err := s.issueSession(ctx, user, methods)
	if err != nil {
		return User{}, AuthTokens{}, err
	}
	// node-auth auth.router.ts:968: POST /2fa/verify completing the second step
	// of a password login. It is identity.auth.login.success and not a name of
	// its own — the credential is in `data.method`, which is what makes five
	// sites share one name.
	s.publish(ctx, func() Event {
		return Event{
			Name:      EventAuthLoginSuccess,
			UserID:    user.ID,
			SessionID: sessionID,
			Data:      map[string]any{"method": loginMethodTOTP},
		}
	})
	return user, tokens, nil
}

func (s *Service) GetMetadata(ctx context.Context, userID string) (map[string]any, error) {
	if s.metadata == nil {
		return nil, ErrFeatureNotSupported
	}
	return s.metadata.GetMetadata(ctx, userID)
}

func (s *Service) UpdateMetadata(ctx context.Context, userID string, metadata map[string]any) error {
	if s.metadata == nil {
		return ErrFeatureNotSupported
	}
	return s.metadata.UpdateMetadata(ctx, userID, metadata)
}

func (s *Service) CreateRole(ctx context.Context, role string, permissions []string) error {
	if s.rbac == nil {
		return ErrFeatureNotSupported
	}
	return s.rbac.CreateRole(ctx, role, permissions)
}

func (s *Service) AssignRole(ctx context.Context, userID, role, tenantID string) error {
	if s.rbac == nil {
		return ErrFeatureNotSupported
	}
	return s.rbac.AddRoleToUser(ctx, userID, role, tenantID)
}

func (s *Service) UserHasPermission(ctx context.Context, userID, permission, tenantID string) (bool, error) {
	if s.rbac == nil {
		return false, ErrFeatureNotSupported
	}
	return s.rbac.UserHasPermission(ctx, userID, permission, tenantID)
}

func (s *Service) CreateTenant(ctx context.Context, name string, config map[string]any) (Tenant, error) {
	if s.tenants == nil {
		return Tenant{}, ErrFeatureNotSupported
	}
	id, err := newID("tnt")
	if err != nil {
		return Tenant{}, err
	}
	return s.tenants.CreateTenant(ctx, Tenant{
		ID:        id,
		Name:      name,
		IsActive:  true,
		Config:    config,
		CreatedAt: s.now(),
	})
}

func (s *Service) AddUserToTenant(ctx context.Context, userID, tenantID string) error {
	if s.tenants == nil {
		return ErrFeatureNotSupported
	}
	return s.tenants.AssociateUserWithTenant(ctx, userID, tenantID)
}

func (s *Service) DisableTOTP(ctx context.Context, userID, tenantID string) error {
	ts, ok := s.users.(TOTPStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	if err := ts.UpdateTOTPSecret(ctx, userID, tenantID, "", false); err != nil {
		return err
	}
	// node-auth auth.router.ts:997, once the secret is gone. The two policy
	// refusals that guard the dev line's route — the per-user require2FA and the
	// settings store's system-wide one — return before it and publish nothing;
	// in this port those live above this call, on Auth, so a refused disable
	// never reaches here either.
	s.publish(ctx, func() Event {
		return Event{Name: EventUser2FADisabled, UserID: userID}
	})
	return nil
}

func (s *Service) ListSessions(ctx context.Context, userID, tenantID string) ([]Session, error) {
	store, ok := s.sessions.(SessionAdminStore)
	if !ok {
		return nil, ErrFeatureNotSupported
	}
	return store.ListSessionsForUser(ctx, userID, tenantID)
}

// RevokeSessionByID revokes one session of any account, through
// SessionAdminStore. Under Config.SessionRevokedEvents it announces it
// (identity.session.revoked, SessionRevokedByID) when the store can say whose
// session it was.
func (s *Service) RevokeSessionByID(ctx context.Context, sessionID string) error {
	store, ok := s.sessions.(SessionAdminStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	if err := store.RevokeSessionByID(ctx, sessionID); err != nil {
		return err
	}
	s.announceSessionRevokedByID(ctx, sessionID)
	return nil
}

func (s *Service) CleanupExpiredSessions(ctx context.Context) (int, error) {
	store, ok := s.sessions.(SessionAdminStore)
	if !ok {
		return 0, ErrFeatureNotSupported
	}
	return store.DeleteExpiredSessions(ctx, s.now())
}

// ListUsers, ListAllSessions and ListAllRoles resolve the three admin listers.
// They are the capability half of AdminUserStore, SessionLister and RoleLister:
// the assertion that fails here is what M8's `GET /admin/api/users`,
// `/admin/api/sessions` and `/admin/api/roles` turn into the reference's 501
// (admin.router.ts:754, :1093, :1133), so ErrFeatureNotSupported on these three
// means "the configured store cannot enumerate", never "there is nothing there".
// An empty page and this error are different answers and the router must keep
// them apart.
//
// Nothing is filtered, clamped or defaulted on the way through. `limit` clamped
// to 100 and defaulting to 20, `offset` defaulting to 0, the in-memory `filter`
// over a 500-row batch at offset 0, and the best-effort `total` are all query
// semantics of the route rather than of the store (admin.router.ts:750-782), and
// they belong to M8; passing them through untouched is what leaves M8 free to
// implement them without reopening this seam.
func (s *Service) ListUsers(ctx context.Context, tenantID string, limit, offset int) ([]User, error) {
	store, ok := s.users.(AdminUserStore)
	if !ok {
		return nil, ErrFeatureNotSupported
	}
	return store.ListUsers(ctx, tenantID, limit, offset)
}

func (s *Service) ListAllSessions(ctx context.Context, limit, offset int) ([]Session, error) {
	store, ok := s.sessions.(SessionLister)
	if !ok {
		return nil, ErrFeatureNotSupported
	}
	return store.GetAllSessions(ctx, limit, offset)
}

// ListAllRoles asserts on s.rbac, which — unlike s.users and s.sessions — is
// optional and may be nil. A type assertion on a nil interface value fails
// rather than panicking, so the one check covers both "no RBAC store configured"
// and "the configured one cannot enumerate"; the route answers 404 for the first
// and 501 for the second (admin.router.ts:1130, :1133), and tells them apart by
// asking whether it was given a store, not by reading this error.
func (s *Service) ListAllRoles(ctx context.Context) ([]string, error) {
	store, ok := s.rbac.(RoleLister)
	if !ok {
		return nil, ErrFeatureNotSupported
	}
	return store.GetAllRoles(ctx)
}

// UpdateProfile applies a partial profile update: a nil field in the input is
// one the caller did not submit and must be left as it is stored (§3.5).
//
// UserAccountStore.UpdateProfile takes both names by value, so a nil field is
// resolved against the current record before the write rather than by widening
// the store interface — a store written against this package keeps compiling and
// still gets partial semantics. The read-modify-write is not atomic; two
// concurrent partial patches of *different* fields can still lose one. Making it
// atomic needs a store-level patch primitive, which is a breaking interface
// change and its own item; silently erasing a field on every single partial call
// is the failure this closes.
//
// Both names are stored exactly as submitted: nothing is trimmed. The reference
// hands the parsed body to userStore.updateProfile untouched (awesome-node-auth
// v1.10.8 auth.router.ts:1214-1215), so a name sent with surrounding whitespace
// keeps it and GET /me answers it back as sent. A store that wants normalised
// names normalises them itself (#35).
func (s *Service) UpdateProfile(ctx context.Context, in UpdateProfileInput) (User, error) {
	accountStore, ok := s.users.(UserAccountStore)
	if !ok {
		return User{}, ErrFeatureNotSupported
	}
	firstName, lastName := in.FirstName, in.LastName
	if firstName == nil || lastName == nil {
		current, err := s.users.GetUserByID(ctx, in.UserID, in.TenantID)
		if err != nil {
			return User{}, fmt.Errorf("auth: update profile: %w", err)
		}
		if firstName == nil {
			firstName = &current.FirstName
		}
		if lastName == nil {
			lastName = &current.LastName
		}
	}
	updated, err := accountStore.UpdateProfile(ctx, in.UserID, in.TenantID, *firstName, *lastName)
	if err != nil {
		return User{}, fmt.Errorf("auth: update profile: %w", err)
	}
	return s.enrichUser(ctx, updated)
}

// DeleteAccount runs the reference's account cleanup in the reference's order
// (auth.router.ts:1597-1636): sessions, then role assignments, then tenant
// memberships, then metadata, and the user record last. The order is not
// cosmetic — deleting the identity first and failing anywhere afterwards leaves
// sessions that still authenticate a user who no longer exists.
func (s *Service) DeleteAccount(ctx context.Context, in DeleteAccountInput) error {
	accountStore, ok := s.users.(UserAccountStore)
	if !ok {
		return ErrFeatureNotSupported
	}
	if adminStore, ok := s.sessions.(SessionAdminStore); ok {
		sessions, err := adminStore.ListSessionsForUser(ctx, in.UserID, in.TenantID)
		if err == nil {
			for _, session := range sessions {
				_ = adminStore.RevokeSessionByID(ctx, session.ID)
			}
		}
	}
	if s.rbac != nil {
		roles, err := s.rbac.GetRolesForUser(ctx, in.UserID, in.TenantID)
		if err == nil {
			for _, role := range roles {
				_ = s.rbac.RemoveRoleFromUser(ctx, in.UserID, role, in.TenantID)
			}
		}
	}
	if s.tenants != nil {
		tenants, err := s.tenants.GetTenantsForUser(ctx, in.UserID)
		if err == nil {
			for _, tenant := range tenants {
				_ = s.tenants.DisassociateUserFromTenant(ctx, in.UserID, tenant.ID)
			}
		}
	}
	if s.metadata != nil {
		_ = s.metadata.ClearMetadata(ctx, in.UserID)
	}
	if err := accountStore.DeleteUser(ctx, in.UserID, in.TenantID); err != nil {
		return fmt.Errorf("auth: delete account: %w", err)
	}
	// node-auth auth.router.ts:1776, last of all — after every store the route
	// touches and after the cookies are cleared, which in this port the adapter
	// does on the way out. The user id is all the payload carries, and it names
	// an account that no longer exists: a subscriber that wants anything else
	// about the user has to have kept it from an earlier event, which is the
	// same constraint the dev line's subscribers work under.
	s.publish(ctx, func() Event {
		return Event{Name: EventUserDeleted, UserID: in.UserID}
	})
	return nil
}

func (s *Service) resolveUser(ctx context.Context, userID, email, tenantID string) (User, error) {
	trimmedUserID := strings.TrimSpace(userID)
	trimmedEmail := strings.TrimSpace(email)
	if trimmedUserID != "" {
		return s.users.GetUserByID(ctx, trimmedUserID, tenantID)
	}
	if trimmedEmail != "" {
		return s.users.GetUserByEmail(ctx, normalizeEmail(trimmedEmail), tenantID)
	}
	return User{}, ErrInvalidCredentials
}

func (s *Service) requiresTwoFactor(user User) bool {
	hasTOTP := user.IsTOTPEnabled && strings.TrimSpace(user.TOTPSecret) != ""
	return s.cfg.Require2FA || user.Require2FA || hasTOTP
}

// emailVerificationMode returns the normalized Config.EmailVerificationMode,
// falling back to none so that embedders that never set it keep the historical
// behaviour: a self-registered user is usable right away, and a user that is
// unverified for any other reason is still refused at login.
func (s *Service) emailVerificationMode() string {
	mode := strings.ToLower(strings.TrimSpace(s.cfg.EmailVerificationMode))
	if mode == "" {
		return EmailVerificationModeNone
	}
	return mode
}

func (s *Service) validateSessionForAccess(ctx context.Context, claims tokenClaims) error {
	mode := strings.ToLower(strings.TrimSpace(s.cfg.SessionCheckOn))
	if mode == "" {
		mode = SessionCheckOnRefresh
	}
	if mode != SessionCheckOnAllCalls {
		return nil
	}
	if strings.TrimSpace(claims.Sid) == "" {
		return ErrInvalidToken
	}

	session, supported, err := s.lookupSession(ctx, claims.Sid, claims.Sub, claims.Tid)
	if !supported {
		s.logf("auth: session all-calls check requested but session store does not support lookup")
		return nil
	}
	if err != nil {
		return ErrSessionNotFound
	}
	return s.validateSessionState(session, claims)
}

// revokeSession marks one session revoked: through SessionAdminStore when the
// store has it, and otherwise by looking the session up and writing it back
// with RevokedAt set. It is what the IdP uses to undo a replayed code's
// exchange.
func (s *Service) revokeSession(ctx context.Context, sessionID, userID, tenantID string) error {
	if admin, ok := s.sessions.(SessionAdminStore); ok {
		return admin.RevokeSessionByID(ctx, sessionID)
	}
	session, supported, err := s.lookupSession(ctx, sessionID, userID, tenantID)
	if !supported {
		return ErrFeatureNotSupported
	}
	if err != nil {
		return err
	}
	now := s.now()
	session.RevokedAt = &now
	return s.sessions.UpdateSession(ctx, session)
}

// canLookupSessions reports whether the session store can find a session by
// its id, through either of the two optional interfaces lookupSession tries.
func (s *Service) canLookupSessions() bool {
	if _, ok := s.sessions.(SessionLookupStore); ok {
		return true
	}
	_, ok := s.sessions.(SessionAdminStore)
	return ok
}

// lookupSession finds session sessionID of user userID in tenant tenantID:
// through SessionLookupStore when the store has it, and otherwise by listing
// the user's sessions through SessionAdminStore. supported is false when the
// store offers neither. err is ErrSessionNotFound when the session is not
// there — the store answered ErrSessionNotFound itself, or the listing does
// not contain it — and the store's own error otherwise, so that a caller can
// tell a session that is gone from a store that failed. The caller decides what an unsupported store means:
// the all-calls access check lets the token through with a log line, as it
// always has, and the IdP's refresh_token grant never issues a token it could
// not check.
func (s *Service) lookupSession(ctx context.Context, sessionID, userID, tenantID string) (session Session, supported bool, err error) {
	if lookup, ok := s.sessions.(SessionLookupStore); ok {
		session, err := lookup.GetSessionByID(ctx, sessionID)
		if err != nil {
			return Session{}, true, err
		}
		return session, true, nil
	}
	if admin, ok := s.sessions.(SessionAdminStore); ok {
		sessions, err := admin.ListSessionsForUser(ctx, userID, tenantID)
		if err != nil {
			return Session{}, true, err
		}
		for _, session := range sessions {
			if session.ID == sessionID {
				return session, true, nil
			}
		}
		return Session{}, true, ErrSessionNotFound
	}
	return Session{}, false, nil
}

func (s *Service) validateSessionState(session Session, claims tokenClaims) error {
	if session.ID != claims.Sid {
		return ErrInvalidToken
	}
	if session.UserID != claims.Sub {
		return ErrInvalidToken
	}
	if session.TenantID != claims.Tid {
		return ErrInvalidToken
	}
	if session.RevokedAt != nil {
		return ErrSessionRevoked
	}
	if s.now().After(session.ExpiresAt.Add(s.cfg.ClockSkew)) {
		return ErrInvalidToken
	}
	return nil
}

// enrichUser is the full profile — the stores' enrichment and then the custom
// claims — for the calls whose result is rendered as one: Me, UpdateProfile,
// UpdatePhoneNumber. Authenticate takes only the first half; see there.
func (s *Service) enrichUser(ctx context.Context, user User) (User, error) {
	return s.enrichCustomClaims(ctx, s.enrichFromStores(ctx, user)), nil
}

// enrichFromStores fills Metadata, Roles, Permissions and Tenants from the
// optional stores. Each read is best effort: a failure is logged and the field
// left as it was, so a profile is never refused for a store that is down.
func (s *Service) enrichFromStores(ctx context.Context, user User) User {
	if s.metadata != nil {
		metadata, err := s.metadata.GetMetadata(ctx, user.ID)
		if err != nil {
			s.logf("auth: metadata enrichment skipped for user %q: %v", user.ID, err)
		} else {
			user.Metadata = metadata
		}
	}
	if s.rbac != nil {
		roles, err := s.rbac.GetRolesForUser(ctx, user.ID, user.TenantID)
		if err != nil {
			s.logf("auth: role enrichment skipped for user %q: %v", user.ID, err)
		} else {
			user.Roles = roles
			permissions, err := s.rbac.GetPermissionsForUser(ctx, user.ID, user.TenantID)
			if err != nil {
				s.logf("auth: permission enrichment skipped for user %q: %v", user.ID, err)
			} else {
				user.Permissions = permissions
			}
		}
	}
	if s.tenants != nil {
		tenants, err := s.tenants.GetTenantsForUser(ctx, user.ID)
		if err != nil {
			s.logf("auth: tenant enrichment skipped for user %q: %v", user.ID, err)
		} else {
			user.Tenants = tenants
		}
	}
	return user
}

// enrichCustomClaims fills CustomClaims from Config.BuildTokenClaims, best
// effort as above. The user handed to the hook is the enriched one, so a
// builder — or the endpoint behind a ClaimsWebhook — sees roles and tenants
// here that it does not see at mint time, where the stored row is all there is.
func (s *Service) enrichCustomClaims(ctx context.Context, user User) User {
	if s.cfg.BuildTokenClaims == nil {
		return user
	}
	claims, err := s.cfg.BuildTokenClaims(ctx, user)
	if err != nil {
		s.logf("auth: custom claim enrichment skipped for user %q: %v", user.ID, err)
		return user
	}
	user.CustomClaims = claims
	return user
}

func (s *Service) logf(format string, args ...any) {
	if s.cfg.Logger != nil {
		s.cfg.Logger(format, args...)
	}
}
