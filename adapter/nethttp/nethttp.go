package nethttp

import (
	"context"
	"net/http"

	auth "github.com/nik2208/awesome-go-auth"
)

// UserFromContext reads authenticated user data from context.
//
// The key belongs to the root package (auth.ContextWithUser), so a middleware
// written there — auth.ResourceServerMiddleware — hands its principal to a
// handler mounted here without either side knowing about the other.
func UserFromContext(ctx context.Context) (auth.User, bool) {
	return auth.UserFromContext(ctx)
}

// Adapter exposes standard net/http handlers and middleware.
type Adapter struct {
	auth *auth.Auth
	cfg  auth.HTTPConfig
}

// New returns a net/http adapter using the default wire conventions.
func New(a *auth.Auth) *Adapter {
	return NewWithConfig(a, auth.DefaultHTTPConfig())
}

// NewWithConfig returns a net/http adapter using the supplied wire conventions.
func NewWithConfig(a *auth.Auth, cfg auth.HTTPConfig) *Adapter {
	return &Adapter{auth: a, cfg: a.ResolveHTTPConfig(cfg)}
}

// Config reports the resolved wire conventions this adapter serves.
func (a *Adapter) Config() auth.HTTPConfig { return a.cfg }

// Middleware validates access tokens and injects the authenticated user in context.
func Middleware(a *auth.Auth) func(http.Handler) http.Handler {
	return New(a).Middleware()
}

// Mount attaches auth endpoints to the provided mux.
func Mount(mux *http.ServeMux, a *auth.Auth) {
	New(a).Mount(mux)
}

// MountWithConfig attaches auth endpoints using the supplied wire conventions.
func MountWithConfig(mux *http.ServeMux, a *auth.Auth, cfg auth.HTTPConfig) {
	NewWithConfig(a, cfg).Mount(mux)
}

// Middleware validates access tokens and injects user context.
//
// It authenticates through Auth.VerifyAccess, which reads no user store, as
// the reference's authMiddleware does (auth.middleware.ts:44-61 at v1.10.8):
// the user in context is built from the verified token — its base claims and
// tid, with CustomClaims nil — plus the optional stores' enrichment (metadata,
// roles, permissions, tenants). A token whose user has been deleted
// therefore reaches the handler, and the handler answers for the missing user
// itself (#31). Config.BuildTokenClaims is not run — it is a mint-time hook,
// with a ClaimsWebhook behind it a network round trip. GET /me is the one route
// that runs it; see Me.
func (a *Adapter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accessToken := auth.AccessTokenFromRequest(r)
			if accessToken == "" {
				auth.WriteHTTPError(w, auth.HTTPErrNoAccessToken)
				return
			}
			user, err := a.auth.VerifyAccess(r.Context(), accessToken)
			if err != nil {
				auth.WriteHTTPError(w, auth.AccessHTTPError(err))
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.ContextWithUser(r.Context(), user)))
		})
	}
}

// Mount attaches auth endpoints.
//
// Under HTTPConfig.ResourceServer the credential routes are not registered at
// all — see mountCredentialRoutes and auth.ResourceServerGatedRoutes.
func (a *Adapter) Mount(mux *http.ServeMux) {
	prefix := a.cfg.Prefix()
	// IdP mode: the JWKS document, mounted first and bare. The reference
	// registers it before every middleware so that it is always public
	// (auth.router.ts:473-474), spreads no rate limiter onto it (:490), and
	// registers it only when an idProvider block is configured
	// (:473); here that condition is auth.WithIDP. GET only, as there; net/http
	// routes HEAD to a GET pattern itself, which is Express's own fallback from
	// HEAD to the GET handler.
	if idp := a.auth.IDP(); idp != nil {
		mux.Handle("GET "+prefix+idp.JWKSPath(), a.auth.JWKSHandler())
		// And the four OIDC endpoints beside it, from the same condition and on
		// the same terms: public, ahead of the CSRF and auth middleware, for
		// every method — auth.OIDCMounts says why that is the method set. These
		// four have no counterpart in the reference; they are the endpoints
		// (*auth.IDP).RegisterHandlers mounts, at the same paths, now inside the
		// mount the conformance suite exercises. A host that also calls
		// RegisterHandlers on this mux with this prefix registers the identical
		// pattern twice and ServeMux panics; see that method.
		//
		// Two of them — /authorize, which takes a password, and /token, which
		// mints this instance's session pair — carry ResourceServerGated and
		// are skipped under HTTPConfig.ResourceServer, for the same reason the
		// credential routes below are. The mount stays here rather than moving
		// into that block so the two that are not gated keep their place ahead
		// of every middleware.
		for _, mount := range idp.OIDCMounts() {
			if mount.ResourceServerGated && a.cfg.ResourceServer {
				continue
			}
			mux.Handle(prefix+mount.Path, mount.Handler)
		}
	}

	// The built-in UI, mounted only when it is enabled — the reference gates its
	// whole ui router on config.ui.enabled (auth.router.ts:1639-1648). One
	// handler for the whole subtree, as there; handler in ui.go.
	//
	// Two patterns because net/http's subtree pattern does not cover its own
	// root: with only "<prefix>/ui/" registered, a request for "<prefix>/ui"
	// gets a 301 to the trailing-slash form, where Express serves the login page
	// at both. GET only, as the reference's router serves nothing else — its
	// catch-all next()s every non-GET and its static layer handles GET and HEAD
	// — and net/http routes HEAD to a GET pattern itself.
	if a.cfg.UI.Enabled {
		ui := a.UIHandler()
		mux.Handle("GET "+prefix+auth.UIRoute, ui)
		mux.Handle("GET "+prefix+auth.UIRoute+"/", ui)
	}

	if !a.cfg.ResourceServer {
		a.mountCredentialRoutes(mux, prefix)
	}
	// /me authenticates itself (see Me) rather than sitting behind Middleware,
	// so the token is verified once and the claims hook runs once.
	mux.Handle("GET "+prefix+"/me", a.guard(http.HandlerFunc(a.Me)))
	mux.Handle("GET "+prefix+"/sessions", a.guard(a.Middleware()(http.HandlerFunc(a.Sessions))))
	mux.Handle("DELETE "+prefix+"/sessions/{handle}", a.guard(a.Middleware()(http.HandlerFunc(a.RevokeSession))))
	mux.Handle("POST "+prefix+"/sessions/cleanup", a.guard(http.HandlerFunc(a.CleanupSessions)))
	mux.Handle("PATCH "+prefix+"/profile", a.guard(a.Middleware()(http.HandlerFunc(a.UpdateProfile))))
	mux.Handle("POST "+prefix+"/add-phone", a.guard(a.Middleware()(http.HandlerFunc(a.AddPhone))))
	mux.Handle("DELETE "+prefix+"/account", a.guard(a.Middleware()(http.HandlerFunc(a.DeleteAccount))))
	// OAuth and account linking; handlers in oauth.go.
	mux.Handle("GET "+prefix+"/oauth/{provider}", a.OAuthAuthorizeHandler())
	mux.Handle("GET "+prefix+"/oauth/{provider}/callback", a.OAuthCallbackHandler())
	mux.Handle("POST "+prefix+"/oauth/{provider}/native", a.OAuthNativeHandler())
	mux.Handle("GET "+prefix+"/linked-accounts", a.LinkedAccountsHandler())
	mux.Handle("DELETE "+prefix+"/linked-accounts/{provider}/{providerAccountId}", a.UnlinkAccountHandler())
	mux.Handle("POST "+prefix+"/link-request", a.LinkRequestHandler())
	mux.Handle("POST "+prefix+"/link-verify", a.LinkVerifyHandler())

	// Documentation, last: the reference registers both at the end of the
	// router (auth.router.ts:1656-1677) and only under its swagger option,
	// which is HTTPConfig.Docs.Enabled here. Neither route carries a guard of
	// its own there, but both sit after the router-level CSRF auto-init
	// (:529-538), so both go through the CSRF middleware here — the handlers in
	// docs.go wrap themselves in it, as the OAuth ones do. GET only, as there;
	// net/http routes HEAD to a GET pattern itself.
	if a.cfg.Docs.Enabled {
		mux.Handle("GET "+prefix+auth.DocsSpecPath, a.OpenAPIHandler())
		mux.Handle("GET "+prefix+auth.DocsUIPath, a.SwaggerUIHandler())
	}

	// The admin console, mounted only when it is configured — Admin.Enabled and
	// an access decision, which is what HTTPConfig.AdminMounted reports. It
	// mounts at Admin.Path and not under prefix: the reference's admin router
	// is a sibling of the auth router, not a child (admin.go).
	//
	// Two patterns, as for the UI, because net/http's subtree pattern does not
	// cover its own root. Every method, unlike the UI: this router answers POST
	// on /login and /logout as well as GET on the four read routes, and the
	// handler itself is what 404s a method it does not serve.
	if a.cfg.AdminMounted() {
		admin := a.AdminHandler()
		adminPath := a.cfg.AdminPath()
		mux.Handle(adminPath, admin)
		mux.Handle(adminPath+"/", admin)
	}

	// The tools router, mounted only when it is configured — Tools.Enabled, an
	// AuthTools to serve and an access decision, which is what
	// HTTPConfig.ToolsMounted reports. It mounts at Tools.Path and not under
	// prefix, for the reason the admin console does: the reference's
	// createToolsRouter is a sibling of the auth router, not a child
	// (auth.ToolsOptions).
	//
	// Two patterns, as for the admin console, because net/http's subtree pattern
	// does not cover its own root. Every method: from U23 on this router answers
	// POST on /track, /notify and /webhook as well as GET on the read routes,
	// and the handler itself is what 404s a method it does not serve.
	if a.cfg.ToolsMounted() {
		tools := a.ToolsHandler()
		toolsPath := a.cfg.ToolsPath()
		mux.Handle(toolsPath, tools)
		mux.Handle(toolsPath+"/", tools)
	}
}

// mountCredentialRoutes registers the twenty-one routes that create, prove,
// deliver or change a credential — auth.ResourceServerGatedRoutes, which is the
// same list and carries the reasoning. HTTPConfig.ResourceServer is the switch
// that skips this call, and HTTPConfig.ClosedRegistration the one that skips
// POST /register alone (auth.HTTPConfig.RegisterMounted).
func (a *Adapter) mountCredentialRoutes(mux *http.ServeMux, prefix string) {
	if a.cfg.RegisterMounted() {
		mux.Handle("POST "+prefix+auth.RegisterRoute, a.guard(http.HandlerFunc(a.Register)))
	}
	mux.Handle("POST "+prefix+"/login", a.guard(http.HandlerFunc(a.Login)))
	mux.Handle("POST "+prefix+"/refresh", a.guard(http.HandlerFunc(a.Refresh)))
	mux.Handle("POST "+prefix+"/logout", a.guard(http.HandlerFunc(a.Logout)))

	// Passwordless and 2FA (passwordless.go). The four send/verify routes are
	// unauthenticated by contract; the three enrolment routes are authenticated
	// and are therefore the only ones CSRF-checked. Under Config.EnrolOnLogin,
	// /2fa/setup and /2fa/verify-setup authenticate themselves rather than
	// sitting behind the access middleware, because they also accept the
	// enrolment token of a 2FA_SETUP_REQUIRED answer
	// (auth.Auth.TOTPEnrolmentCaller); without it they sit behind the
	// middleware, as they always did.
	mux.Handle("POST "+prefix+"/magic-link/send", a.credentialGuard(http.HandlerFunc(a.MagicLinkSend)))
	mux.Handle("POST "+prefix+"/magic-link/verify", a.credentialGuard(http.HandlerFunc(a.MagicLinkVerify)))
	mux.Handle("POST "+prefix+"/sms/send", a.credentialGuard(http.HandlerFunc(a.SMSSend)))
	mux.Handle("POST "+prefix+"/sms/verify", a.credentialGuard(http.HandlerFunc(a.SMSVerify)))
	mux.Handle("POST "+prefix+"/2fa/setup", a.guard(a.enrolmentGate(http.HandlerFunc(a.TwoFactorSetup))))
	mux.Handle("POST "+prefix+"/2fa/verify-setup", a.guard(a.enrolmentGate(http.HandlerFunc(a.TwoFactorVerifySetup))))
	mux.Handle("POST "+prefix+"/2fa/verify", a.guard(http.HandlerFunc(a.TwoFactorVerify)))
	mux.Handle("POST "+prefix+"/2fa/disable", a.guard(a.Middleware()(http.HandlerFunc(a.TwoFactorDisable))))
	// The session step-up (auth step_up.go): behind the access middleware, as
	// /2fa/disable, and inside guard, so HTTPConfig.RateLimiter throttles its
	// SMS sends as it does /sms/send's.
	mux.Handle("POST "+prefix+auth.StepUpRoute, a.guard(a.Middleware()(http.HandlerFunc(a.TwoFactorStepUp))))
	mux.Handle("GET "+prefix+auth.StepUpMethodsRoute, a.guard(a.Middleware()(http.HandlerFunc(a.TwoFactorStepUpMethods))))
	// Password management and email verification (wire-contract §2). Handlers in
	// password_email.go.
	mux.Handle("POST "+prefix+"/forgot-password", a.credentialGuard(http.HandlerFunc(a.ForgotPassword)))
	mux.Handle("POST "+prefix+"/reset-password", a.credentialGuard(http.HandlerFunc(a.ResetPassword)))
	mux.Handle("POST "+prefix+"/change-password", a.guard(a.Middleware()(http.HandlerFunc(a.ChangePassword))))
	mux.Handle("POST "+prefix+"/send-verification-email", a.guard(a.Middleware()(http.HandlerFunc(a.SendVerificationEmail))))
	mux.Handle("GET "+prefix+"/verify-email", a.guard(http.HandlerFunc(a.VerifyEmail)))
	mux.Handle("POST "+prefix+"/change-email/request", a.guard(a.Middleware()(http.HandlerFunc(a.ChangeEmailRequest))))
	mux.Handle("POST "+prefix+"/change-email/confirm", a.credentialGuard(http.HandlerFunc(a.ChangeEmailConfirm)))
	// The invitation accept route (invitations.go): a credential route, so it
	// is here and gone under ResourceServer, but not one of the twenty-one —
	// it exists only on an Auth with an InvitationStore, and
	// ClosedRegistration, which closes sign-up, leaves it mounted because it
	// is how an invite-only deployment gets its accounts.
	if a.auth.InvitationsEnabled() {
		mux.Handle("POST "+prefix+auth.InvitationAcceptRoute, a.InvitationAcceptHandler())
	}
}

// guard wraps a mounted route in the outer chain every auth route carries: the
// rate-limiter slot, then the CSRF middleware, which also distributes the CSRF
// cookie the browser clients read.
//
// The order is the reference's. It spreads its rate limiter onto each route
// ahead of the auth middleware (auth.router.ts:468, :656), so a refusal is
// answered before any token is verified, any store is read or any double-submit
// pair is compared. HTTPConfig.RateLimiter carries the rest of the reasoning;
// with no limiter configured this is the CSRF middleware alone, unchanged.
//
// It wraps every route of the auth router, which is what the reference spreads
// ...rl onto, and not the JWKS document, which is mounted bare above as it is
// there (:490). The one place the two lines do not coincide is the OAuth pair
// when the provider is not configured: the reference swaps in bare 404 stubs
// carrying no rl (:1361-1362, :1407-1408) where this port keeps the guarded
// handler and decides inside it. See auth.HTTPConfig.RateLimiter.
// guard is the outer chain every auth route carries: the event-context carrier
// outermost, then the rate-limiter slot, then the CSRF middleware.
//
// auth.EventContextMiddleware goes first because it cannot refuse a request and
// because the two middlewares after it can — a limiter or a CSRF check that
// answers is host-reachable code, and it should find the correlation id already
// installed. See that function for the rest of the reasoning, and
// auth.HTTPConfig.RateLimiter for why the other two are in this order.
// enrolmentGate is what the two enrolment routes sit behind inside guard: the
// access middleware when Config.EnrolOnLogin is off, exactly as before the
// option existed; and when it is on, a marker that tells the handlers to
// authenticate the request themselves, because they then take the enrolment
// token too. The marker is what keeps a user an outer middleware put in the
// request context from standing in for the credential the access middleware
// used to demand on these routes: behind the gate, only the request's own
// credential counts. EnrolmentGate exposes it to the chi adapter, which mounts
// the same handlers.
func (a *Adapter) enrolmentGate(h http.Handler) http.Handler {
	if a.auth.EnrolOnLogin() {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), selfAuthenticatedKey{}, true)))
		})
	}
	return a.Middleware()(h)
}

// selfAuthenticatedKey marks a request enrolmentGate let through under
// Config.EnrolOnLogin: the enrolment handlers authenticate it from its own
// credential and ignore any user already in its context.
type selfAuthenticatedKey struct{}

// EnrolmentGate returns the middleware Mount puts between guard and
// TwoFactorSetup or TwoFactorVerifySetup: Middleware when Config.EnrolOnLogin
// is off, and a pass-through when it is on. An adapter that mounts those two
// handlers on its own router wraps them in it to serve what Mount serves.
func (a *Adapter) EnrolmentGate() func(http.Handler) http.Handler {
	return a.enrolmentGate
}

func (a *Adapter) guard(h http.Handler) http.Handler {
	return auth.EventContextMiddleware(a.cfg)(auth.RateLimitMiddleware(a.cfg)(auth.CSRFMiddleware(a.cfg)(h)))
}

// credentialGuard is guard for the public routes that send or spend a
// one-time credential, with the body bound in front of it:
// auth.CredentialRouteBodyLimit refuses a body over 16 KiB with 413 before the
// rate limiter or the handler reads it.
func (a *Adapter) credentialGuard(h http.Handler) http.Handler {
	return auth.CredentialRouteBodyLimit(a.guard(h))
}

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	TenantID string `json:"tenantId"`
	// EmailLang selects the language of the verification mail
	// Config.SendVerificationOnRegister sends.
	EmailLang string `json:"emailLang"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	TenantID string `json:"tenantId"`
}

// Register handles POST <prefix>/register.
func (a *Adapter) Register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !auth.DecodeOptionalJSON(w, r, &req) {
		return
	}
	user, tokens, err := a.auth.Register(r.Context(), auth.RegisterInput{Email: req.Email, Password: req.Password, TenantID: req.TenantID, LinkBase: a.linkBase(r), Lang: req.EmailLang})
	if err != nil {
		auth.WriteServiceError(w, err)
		return
	}
	a.cfg.WriteRegistration(w, r, user.ID, tokens)
}

// Login handles POST <prefix>/login.
func (a *Adapter) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !auth.DecodeOptionalJSON(w, r, &req) {
		return
	}
	if req.Email == "" || req.Password == "" {
		auth.WriteHTTPError(w, auth.HTTPErrLoginCredentialsRequired)
		return
	}
	result, err := a.auth.LoginWithChallenge(r.Context(), auth.LoginInput{Email: req.Email, Password: req.Password, TenantID: req.TenantID})
	if err != nil {
		auth.WriteServiceError(w, err)
		return
	}
	// A second factor is not a failure: the challenge is its own body, carrying the
	// tempToken the step-up routes need. See login_2fa.go.
	if result.Challenge != nil {
		auth.WriteTwoFactorChallenge(w, *result.Challenge)
		return
	}
	a.cfg.WriteTokens(w, r, http.StatusOK, result.Tokens, nil)
}

// Refresh handles POST <prefix>/refresh.
func (a *Adapter) Refresh(w http.ResponseWriter, r *http.Request) {
	refreshToken := auth.RefreshTokenFromRequest(r)
	if refreshToken == "" {
		auth.WriteHTTPError(w, auth.HTTPErrNoRefreshToken)
		return
	}
	tokens, err := a.auth.Refresh(r.Context(), refreshToken)
	if err != nil {
		auth.WriteHTTPError(w, auth.RefreshHTTPError(err))
		return
	}
	a.cfg.WriteTokens(w, r, http.StatusOK, tokens, nil)
}

// Logout handles POST <prefix>/logout.
func (a *Adapter) Logout(w http.ResponseWriter, r *http.Request) {
	// Best effort, as in the reference: an absent or already-unusable token must
	// still leave the caller logged out rather than stranded with live cookies.
	a.auth.LogoutRequest(r.Context(), r)
	a.cfg.Cookies.ClearAuthCookies(w, a.cfg.CSRF.Enabled)
	auth.WriteSuccess(w, http.StatusOK, nil)
}

// Me handles GET <prefix>/me. The user object is the whole body: the family
// clients read it unwrapped.
//
// The handler authenticates itself through Auth.Me — the stored user plus
// Config.BuildTokenClaims — rather than reading the user Middleware put in
// context, because Middleware deliberately skips the hook and this body is the
// one place its result (customClaims) is rendered. Mounted bare, as Mount does,
// the token is verified once and the hook runs once; mounted behind Middleware
// by a host anyway, the body is the same and the token is verified twice. A
// token that verifies for a user the store no longer has is the reference's
// 404 {"error":"User not found"} (auth.router.ts:1182-1185 at v1.10.8, #31).
func (a *Adapter) Me(w http.ResponseWriter, r *http.Request) {
	accessToken := auth.AccessTokenFromRequest(r)
	if accessToken == "" {
		auth.WriteHTTPError(w, auth.HTTPErrNoAccessToken)
		return
	}
	user, err := a.auth.Me(r.Context(), accessToken)
	if err != nil {
		auth.WriteHTTPError(w, auth.AccessHTTPError(err))
		return
	}
	auth.WriteJSON(w, http.StatusOK, auth.NewPublicUser(user))
}
