//! The management API. The web interface uses nothing else.

use crate::{
    access::{self, Rights},
    accounts::{self, Account, Accounts, Service, User},
    activity,
    apps::{CATALOG, Classes, Known},
    capture, devices,
    diff::diff,
    directory, guard, ha,
    health::{self, Alerts, Reading},
    ids, leases,
    lists::{self, Attempt, Attempts},
    logs::{self, Filter},
    lookup::{self, Question},
    mail::{self, Mailer},
    model::{Certificate, Cidr, Config, Domain, HostPort, Protocol, PublicKey},
    pair::{self, Pair},
    proxy, release, sessions,
    store::{self, Apply, Store, now},
    syslog::Forwarder,
    system, tls, totp, usage, wireguard,
};
use axum::{
    Extension, Json, Router,
    body::{Body as HttpBody, Bytes},
    extract::{
        ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, Request, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::sync::{Semaphore, SemaphorePermit, mpsc};

mod portal;
use portal::InPortal;
pub use portal::router as portal_router;

const COOKIE: &str = "phoenix_session";
/// Browsers send cookies to every port of a host.
const PORTAL_COOKIE: &str = "phoenix_portal";

pub struct App<A> {
    pub store: Mutex<Store<A>>,
    pub accounts: Mutex<Accounts>,
    /// Directory of the databases.
    pub data: PathBuf,
    pub syslog: Arc<Forwarder>,
    pub mailer: Mailer,
    pub lists: Mutex<Attempts>,
    /// The last try to fetch rules for the detection of attacks.
    pub rules: Mutex<Attempt>,
    pub alerts: Mutex<Alerts>,
    pub pair: Mutex<Pair>,
}

impl<A> App<A> {
    /// Database of the traffic log.
    pub fn logs(&self) -> PathBuf {
        self.data.join("logs.db")
    }

    /// Use of the rules.
    pub fn usage(&self) -> PathBuf {
        self.data.join("usage.db")
    }

    /// Requests to web sites.
    pub fn requests(&self) -> PathBuf {
        self.data.join("requests.db")
    }

    /// Attacks in the traffic.
    pub fn threats(&self) -> PathBuf {
        self.data.join("threats.db")
    }
}

/// A panic in one request must not lock everyone out. Both stores keep their
/// truth on disk, so carrying on is safe.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct ApiError(StatusCode, Value);

impl ApiError {
    fn new(code: StatusCode, text: impl ToString) -> Self {
        ApiError(code, json!({"error": text.to_string()}))
    }
    fn forbidden(text: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, text)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

impl From<store::Error> for ApiError {
    fn from(e: store::Error) -> Self {
        let code = match &e {
            store::Error::Invalid(p) => {
                return ApiError(StatusCode::UNPROCESSABLE_ENTITY, json!({"error": "the configuration has problems", "details": p}));
            }
            store::Error::Conflict(_) => StatusCode::CONFLICT,
            store::Error::NoSuchVersion(_) => StatusCode::NOT_FOUND,
            store::Error::Io(_) | store::Error::Apply(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(code, e)
    }
}

impl From<accounts::Error> for ApiError {
    fn from(e: accounts::Error) -> Self {
        if e == accounts::Error::CodeNeeded {
            return ApiError(StatusCode::UNAUTHORIZED, json!({"error": e.to_string(), "code_needed": true}));
        }
        let code = match e {
            accounts::Error::Refused(_) => StatusCode::BAD_REQUEST,
            accounts::Error::WrongLogin | accounts::Error::WrongCode | accounts::Error::CodeNeeded => StatusCode::UNAUTHORIZED,
            accounts::Error::Locked => StatusCode::TOO_MANY_REQUESTS,
            accounts::Error::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(code, e)
    }
}

impl From<JsonRejection> for ApiError {
    fn from(e: JsonRejection) -> Self {
        // Without the parser's introduction and position.
        let text = e.body_text();
        let text = text.strip_prefix("Failed to deserialize the JSON body into the target type: ").unwrap_or(&text);
        Self::new(e.status(), text.rsplit_once(" at line ").map_or(text, |(t, _)| t))
    }
}

impl From<QueryRejection> for ApiError {
    fn from(e: QueryRejection) -> Self {
        let text = e.body_text();
        Self::new(e.status(), text.strip_prefix("Failed to deserialize query string: ").unwrap_or(&text))
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, e)
    }
}

type Reply = Result<Response, ApiError>;
type Body<T> = Result<Json<T>, JsonRejection>;

fn ok(v: impl serde::Serialize) -> Reply {
    Ok(Json(v).into_response())
}

/// A logged-in administrator or an API token. A handler that takes one cannot be reached
/// without a session.
pub struct Admin {
    account: Account,
    rights: Rights,
    source: String,
    token: String,
}

fn cookie(portal: bool) -> &'static str {
    if portal { PORTAL_COOKIE } else { COOKIE }
}

fn token(h: &HeaderMap, portal: bool) -> Option<&str> {
    // With HTTP/2 every cookie may have a header of its own.
    let mut cookies = h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split("; "));
    cookies.find_map(|c| c.strip_prefix(cookie(portal))?.strip_prefix('='))
}

/// Like [`Admin`], but may still have to set up login codes (second value).
struct Session(Admin, bool);

impl<A: Apply + Send + 'static> FromRequestParts<Arc<App<A>>> for Admin {
    type Rejection = ApiError;
    async fn from_request_parts(p: &mut Parts, app: &Arc<App<A>>) -> Result<Self, ApiError> {
        match Session::from_request_parts(p, app).await? {
            Session(admin, false) => Ok(admin),
            _ => Err(ApiError(StatusCode::FORBIDDEN, json!({"error": "set up login codes first", "codes_required": true}))),
        }
    }
}

impl<A: Apply + Send + 'static> FromRequestParts<Arc<App<A>>> for Session {
    type Rejection = ApiError;
    async fn from_request_parts(p: &mut Parts, app: &Arc<App<A>>) -> Result<Self, ApiError> {
        let denied = || ApiError::new(StatusCode::UNAUTHORIZED, "not logged in");
        let portal = p.extensions.get::<InPortal>().is_some();
        // Tokens are for programs, which have no business in the portal.
        let bearer = p.headers.get(header::AUTHORIZATION).filter(|_| !portal).and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "));
        let is_api = bearer.is_some();
        let token = bearer.or_else(|| token(&p.headers, portal)).ok_or_else(denied)?.to_string();
        let source = p.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string()).unwrap_or_default();
        blocking(app, move |app| {
            let config = lock(&app.store).running()?;
            let mut a = lock(&app.accounts);
            let account = if is_api { a.token(&token)? } else { a.session(&token, now(), &config, portal)? }.ok_or_else(denied)?;
            if account.role == access::VPN && !portal {
                return Err(only_portal());
            }
            let missing = config.require_codes && !is_api && !a.has_mfa(&account.name)?;
            drop(a);
            let rights = access::rights(&account.role, &config);
            Ok(Session(Admin { account, rights, source, token }, missing))
        })
        .await
    }
}

fn only_portal() -> ApiError {
    ApiError::forbidden("this account can only use the VPN portal")
}

impl Admin {
    fn policy(&self) -> Result<(), ApiError> {
        let may = self.rights.edit.contains(&access::Area::Policy);
        if may { Ok(()) } else { Err(ApiError::forbidden("this needs the right to edit the policy")) }
    }

    fn network(&self) -> Result<(), ApiError> {
        let may = self.rights.edit.contains(&access::Area::Network);
        if may { Ok(()) } else { Err(ApiError::forbidden("this needs the right to edit the network")) }
    }

    fn superuser(&self) -> Result<(), ApiError> {
        if self.rights.superuser { Ok(()) } else { Err(ApiError::forbidden("only a superuser may do this")) }
    }

    /// Refuses when `a` and `b` differ in an area this role may not edit.
    fn may_change(&self, a: &Config, b: &Config) -> Result<(), ApiError> {
        if access::superuser_only(a, b) {
            self.superuser()?;
        }
        let not_allowed: Vec<_> = access::changed(a, b).difference(&self.rights.edit).map(|x| format!("{x:?}").to_lowercase()).collect();
        if not_allowed.is_empty() {
            Ok(())
        } else {
            Err(ApiError::forbidden(&format!("your role may not change: {}", not_allowed.join(", "))))
        }
    }

    fn may_edit_something(&self) -> Result<(), ApiError> {
        if self.rights.edit.is_empty() { Err(ApiError::forbidden("your role can only read")) } else { Ok(()) }
    }

    fn audit<A>(&self, app: &App<A>, action: &str, detail: &str) -> Result<(), ApiError> {
        Ok(lock(&app.accounts).audit(&self.account.name, &self.source, action, detail)?)
    }
}

/// Runs work that waits for disks or programs outside the async threads.
async fn blocking<A, T, F>(app: &Arc<App<A>>, f: F) -> Result<T, ApiError>
where
    A: Send + 'static,
    T: Send + 'static,
    F: FnOnce(&App<A>) -> Result<T, ApiError> + Send + 'static,
{
    let app = app.clone();
    match tokio::task::spawn_blocking(move || f(&app)).await {
        Ok(r) => r,
        Err(e) => Err(ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

type Ctx<A> = State<Arc<App<A>>>;

pub fn router<A: Apply + Send + 'static>(app: Arc<App<A>>) -> Router {
    let api = Router::new()
        .route("/login", post(login::<A>))
        .route("/logout", post(logout::<A>))
        .route("/me", get(me::<A>))
        .route("/me/mfa", post(new_mfa::<A>).put(confirm_mfa::<A>).delete(stop_mfa::<A>))
        .route("/me/password", put(own_password::<A>))
        .route("/status", get(status::<A>))
        .route("/health", get(health::<A>))
        .route("/metrics", get(metrics::<A>))
        .route("/interfaces", get(interfaces::<A>))
        .route("/candidate", get(candidate::<A>).put(edit::<A>).delete(discard::<A>))
        .route("/candidate/diff", get(candidate_diff::<A>))
        .route("/candidate/problems", get(problems::<A>))
        .route("/commit", post(commit::<A>))
        .route("/commit/confirm", post(confirm::<A>))
        .route("/versions", get(versions::<A>))
        .route("/versions/{n}", get(version::<A>))
        .route("/versions/{n}/load", post(load::<A>))
        .route("/traffic", get(traffic::<A>))
        .route("/requests", get(requests::<A>))
        .route("/sessions", get(open_sessions::<A>))
        .route("/sessions/end", post(end_sessions::<A>))
        .route("/threats", get(threats::<A>))
        .route("/detection", get(detection::<A>))
        .route("/detection/fetch", post(fetch_rules::<A>))
        .route("/apps", get(catalog::<A>))
        .route("/policy-test", get(policy_test::<A>))
        .route("/capture", get(packet_capture::<A>))
        .route("/leases", get(dhcp_leases::<A>))
        .route("/vpn", get(vpn::<A>))
        .route("/devices", get(portal::all_devices::<A>))
        .route("/devices/{id}", delete(portal::delete_device::<A>))
        .route("/ospf", get(ospf::<A>))
        .route("/ospf/password", put(set_ospf_password::<A>))
        .route("/blocked", get(blocked::<A>).post(block::<A>))
        .route("/blocked/{address}", delete(unblock::<A>))
        .route("/lists", get(address_lists::<A>))
        .route("/lists/{id}/fetch", post(fetch_list::<A>))
        .route("/keys", get(keys::<A>).post(add_key::<A>))
        .route("/keys/{id}", delete(delete_key::<A>))
        .route("/hits", get(hits::<A>))
        .route("/usage", get(rule_usage::<A>))
        .route("/activity", get(traffic_activity::<A>))
        .route("/admins", get(admins::<A>))
        .route("/admins/{name}", delete(delete_admin::<A>).put(set_admin::<A>))
        .route("/mfa", get(mfa_names::<A>))
        .route("/mfa/{name}", delete(delete_mfa::<A>))
        .route("/ldap/password", get(has_bind_password::<A>).put(set_bind_password::<A>))
        .route("/ldap/test", post(test_ldap::<A>))
        .route("/email/password", get(has_mail_password::<A>).put(set_mail_password::<A>))
        .route("/email/test", post(test_email::<A>))
        .route("/tokens", get(tokens::<A>))
        .route("/tokens/{name}", delete(delete_token::<A>).put(set_token::<A>))
        .route("/audit", get(audit_log::<A>))
        .route("/releases", get(releases::<A>).post(install_release::<A>))
        .route("/releases/{n}/choose", post(choose_release::<A>))
        .route("/restart", post(restart::<A>))
        .route("/ha", get(ha_status::<A>))
        .route("/ha/code", post(ha_code::<A>))
        .route("/ha/join", post(ha_join::<A>))
        .route("/ha/suspend", post(ha_suspend::<A>))
        .route("/ha/accept", post(ha_accept::<A>))
        .route("/ha/sync", post(ha_sync::<A>))
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "no such API call") })
        .layer(DefaultBodyLimit::max(16 << 20))
        .layer(axum::middleware::from_fn_with_state(app.clone(), only_on_active::<A>))
        .layer(axum::middleware::map_response(|mut r: Response| async {
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }))
        .with_state(app);
    Router::new().nest("/api/v1", api)
}

/// Changes made on the standby firewall of a pair would be lost, so only what
/// concerns that machine itself is allowed there.
async fn only_on_active<A: Send + 'static>(State(app): Ctx<A>, request: Request, next: Next) -> Response {
    const OWN: [&str; 8] = ["/login", "/logout", "/ldap/test", "/email/test", "/releases", "/restart", "/ha", "/commit/confirm"];
    let path = request.uri().path();
    let path = path.strip_prefix("/api/v1").unwrap_or(path);
    let own = OWN.iter().any(|p| path.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')));
    if request.method() != Method::GET && !own {
        let active = lock(&app.pair).status.changes_belong_to().map(String::from);
        if let Some(name) = active {
            let text = format!("this firewall is on standby, make changes on {name}");
            return ApiError::new(StatusCode::CONFLICT, text).into_response();
        }
    }
    next.run(request).await
}

async fn ha_status<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    ok(&lock(&app.pair).status)
}

fn refused(e: String) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, e)
}

async fn ha_code<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, move |app| {
        admin.audit(app, "create pairing code", "")?;
        ok(json!({"code": pair::new_code(app).map_err(refused)?}))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Join {
    address: HostPort,
    code: String,
}

/// Replaces the configuration and the accounts of this firewall by those of
/// the other one.
async fn ha_join<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<Join>) -> Reply {
    admin.superuser()?;
    let Json(j) = body?;
    blocking(&app, move |app| {
        let host = j.address.host.to_string();
        admin.audit(app, "join a pair", &host)?;
        let address = (host.as_str(), j.address.port.unwrap_or(443)).to_socket_addrs().ok().and_then(|mut a| a.next());
        let address = address.ok_or_else(|| refused(format!("{host} has no address")))?;
        if let Err(e) = pair::join(app, address, &j.code) {
            admin.audit(app, "join a pair failed", &e)?;
            return Err(refused(e));
        }
        ok(json!({}))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suspend {
    suspended: bool,
}

/// Until the next start of this machine.
async fn ha_suspend<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<Suspend>) -> Reply {
    admin.superuser()?;
    let Json(s) = body?;
    blocking(&app, move |app| {
        if !lock(&app.pair).status.configured {
            return Err(refused("high availability is off".into()));
        }
        admin.audit(app, if s.suspended { "suspend" } else { "resume" }, "")?;
        ok(ha::suspend(ha::DIR.as_ref(), s.suspended).map_err(refused)?)
    })
    .await
}

/// Another firewall wants to join. The code is its password.
async fn ha_accept<A: Apply + Send + 'static>(
    State(app): Ctx<A>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    body: Body<pair::Request>,
) -> Reply {
    let Json(r) = body?;
    blocking(&app, move |app| {
        let source = from.ip().to_string();
        lock(&app.accounts).attempt(&source, now())?;
        let result = pair::accept(app, &r);
        let mut a = lock(&app.accounts);
        match result {
            Ok(accepted) => {
                a.forgive(&source);
                a.audit("system", &source, "firewall joined", "")?;
                ok(accepted)
            }
            Err(e) => {
                a.audit("system", &source, "firewall join failed", &e)?;
                Err(refused(e))
            }
        }
    })
    .await
}

async fn ha_sync<A: Apply + Send + 'static>(State(app): Ctx<A>, headers: HeaderMap, body: Body<pair::Report>) -> Reply {
    let failed = |e: String| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e);
    let key = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()?.strip_prefix("Bearer ")).unwrap_or_default().to_string();
    let theirs = body.map(|Json(r)| r);
    blocking(&app, move |app| {
        if !pair::is_peer(app, &key).map_err(failed)? {
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "not the other firewall"));
        }
        ok(pair::answer(app, &theirs?).map_err(failed)?)
    })
    .await
}

#[derive(Deserialize)]
struct Login {
    user: String,
    password: String,
    code: Option<String>,
}

/// Finds out who logs in. Waiting for the directory holds no locks, so local
/// administrators can always log in.
async fn check_login<A: Apply + Send + 'static>(app: &Arc<App<A>>, l: &Login, source: &str) -> Result<User, LoginError> {
    let (user, password, from) = (l.user.clone(), l.password.clone(), source.to_string());
    let ask = blocking(app, move |app| {
        let config = lock(&app.store).running()?;
        let mut a = lock(&app.accounts);
        a.attempt(&from, now())?;
        if config.ldap.servers.is_empty() || a.is_local(&user)? {
            a.check_password(&user, &password)?;
            return Ok(None);
        }
        Ok(Some((config, a.password_of(Service::Ldap)?)))
    });
    let Some((config, secret)) = ask.await? else { return Ok(User::Local(l.user.clone())) };
    // Directories ignore case, and codes are stored by name.
    let user = l.user.to_lowercase();
    if accounts::check_name(&user).is_err() {
        return Err(accounts::Error::WrongLogin.into());
    }
    let found = directory::find(&config.ldap, &secret, &user, Some(&l.password)).await;
    match found {
        Ok(f) if directory::role(&f.groups, &config.ldap_groups).is_some() => Ok(User::Directory(user, f.groups)),
        Ok(f) => Err(LoginError(accounts::Error::WrongLogin.into(), format!("{} is in no group with a role", f.dn))),
        Err(directory::Error::WrongLogin) => Err(accounts::Error::WrongLogin.into()),
        Err(directory::Error::Failed(e)) => {
            let text = "the directory did not answer, only local administrators can log in";
            Err(LoginError(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, text), e))
        }
    }
}

/// With a reason that only goes to the audit log.
struct LoginError(ApiError, String);

impl<E: Into<ApiError>> From<E> for LoginError {
    fn from(e: E) -> Self {
        LoginError(e.into(), String::new())
    }
}

// JSON bodies need the JSON content type, which other sites cannot send here.
async fn login<A: Apply + Send + 'static>(
    State(app): Ctx<A>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    portal: Option<Extension<InPortal>>,
    body: Body<Login>,
) -> Reply {
    let Json(l) = body?;
    let portal = portal.is_some();
    let source = from.ip().to_string();
    let user = check_login(&app, &l, &source).await;
    blocking(&app, move |app| {
        let mut store = lock(&app.store);
        let (config, active) = (store.running()?, store.system().active());
        drop(store);
        let mut a = lock(&app.accounts);
        let name: String = l.user.chars().take(64).collect();
        let mut finish = |u: User| {
            if portal && config.portal.tunnel.is_none() {
                return Err(ApiError::forbidden("the VPN portal is off").into());
            }
            let token = a.finish_login(&u, l.code.as_deref(), &source, now(), portal)?;
            if !portal && a.session(&token, now(), &config, portal)?.is_some_and(|x| x.role == access::VPN) {
                a.logout(&token);
                return Err(only_portal().into());
            }
            Ok((u.account_name(), token))
        };
        let done = user.and_then(&mut finish);
        match done {
            Ok((name, token)) => {
                a.audit(&name, &source, "login", "")?;
                Ok((
                    [(header::SET_COOKIE, format!("{}={token}; Path=/; HttpOnly; Secure; SameSite=Strict", cookie(portal)))],
                    Json(json!({})),
                )
                    .into_response())
            }
            Err(LoginError(e, reason)) => {
                if e.1["code_needed"].is_null() {
                    let why = if reason.is_empty() { e.1["error"].as_str().unwrap_or_default() } else { &reason };
                    a.audit(&name, &source, "login failed", why)?;
                    let wrong = [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS].contains(&e.0);
                    if config.protection.block_logins && active && wrong && a.is_guessing(&source, now()) {
                        let until = now() + u64::from(config.protection.block_hours) * 3600;
                        let reason = "failed logins to the firewall".into();
                        a.block(&guard::Block { address: source.clone(), reason, source: guard::Source::Login, until }, now())?;
                    }
                }
                Err(e)
            }
        }
    })
    .await
}

async fn logout<A: Apply + Send + 'static>(State(app): Ctx<A>, portal: Option<Extension<InPortal>>, Session(admin, _): Session) -> Reply {
    blocking(&app, move |app| {
        admin.audit(app, "logout", "")?;
        lock(&app.accounts).logout(&admin.token);
        Ok((
            [(header::SET_COOKIE, format!("{}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict", cookie(portal.is_some())))],
            Json(json!({})),
        )
            .into_response())
    })
    .await
}

async fn me<A: Apply + Send + 'static>(State(app): Ctx<A>, Session(admin, missing): Session) -> Reply {
    blocking(&app, move |app| {
        let mfa = lock(&app.accounts).has_mfa(&admin.account.name)?;
        ok(json!({"name": admin.account.name, "role": admin.account.role, "rights": admin.rights, "mfa": mfa, "codes_required": missing}))
    })
    .await
}

async fn new_mfa<A: Apply + Send + 'static>(State(app): Ctx<A>, Session(admin, _): Session) -> Reply {
    blocking(&app, move |app| {
        let host = lock(&app.store).running()?.hostname.to_string();
        let secret = lock(&app.accounts).new_mfa(&admin.token)?;
        let url = totp::url(&secret, &admin.account.name, &host);
        let (size, path) = totp::qr(&url).unwrap_or_default();
        ok(json!({"secret": totp::base32(&secret), "url": url, "qr": {"size": size, "path": path}}))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    code: String,
}

async fn confirm_mfa<A: Apply + Send + 'static>(State(app): Ctx<A>, Session(admin, _): Session, body: Body<Code>) -> Reply {
    let Json(c) = body?;
    blocking(&app, move |app| {
        admin.audit(app, "turn on codes", "")?;
        ok(lock(&app.accounts).confirm_mfa(&admin.token, &c.code, now())?)
    })
    .await
}

async fn stop_mfa<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<Code>) -> Reply {
    let Json(c) = body?;
    blocking(&app, move |app| {
        if lock(&app.store).running()?.require_codes {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "login codes are required here"));
        }
        admin.audit(app, "turn off codes", "")?;
        ok(lock(&app.accounts).stop_mfa(&admin.account.name, &c.code, now()).map_err(|e| match e {
            // The session itself is fine.
            accounts::Error::WrongCode => ApiError::new(StatusCode::BAD_REQUEST, e),
            e => e.into(),
        })?)
    })
    .await
}

async fn mfa_names<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, |app| ok(lock(&app.accounts).mfa_names()?)).await
}

/// For someone who lost the phone.
async fn delete_mfa<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(name): Path<String>) -> Reply {
    admin.superuser()?;
    blocking(&app, move |app| {
        admin.audit(app, "remove codes", &name)?;
        ok(lock(&app.accounts).delete_mfa(&name)?)
    })
    .await
}

async fn has_bind_password<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, |app| ok(json!({"set": !lock(&app.accounts).password_of(Service::Ldap)?.is_empty()}))).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindPassword {
    password: String,
}

async fn set_password_of<A: Apply + Send + 'static>(
    app: Arc<App<A>>,
    admin: Admin,
    body: Body<BindPassword>,
    s: Service,
    action: &'static str,
) -> Reply {
    admin.superuser()?;
    let Json(p) = body?;
    blocking(&app, move |app| {
        admin.audit(app, action, "")?;
        // A commit right after this must know it.
        let mut store = lock(&app.store);
        let mut accounts = lock(&app.accounts);
        accounts.set_password_of(s, &p.password)?;
        store.system().set_secrets(accounts.secrets()?);
        ok(())
    })
    .await
}

async fn set_bind_password<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<BindPassword>) -> Reply {
    set_password_of(app, admin, body, Service::Ldap, "set LDAP password").await
}

async fn has_mail_password<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, |app| ok(json!({"set": !lock(&app.accounts).password_of(Service::Email)?.is_empty()}))).await
}

async fn set_mail_password<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<BindPassword>) -> Reply {
    set_password_of(app, admin, body, Service::Email, "set email password").await
}

async fn test_email<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, move |app| {
        admin.audit(app, "test email", "")?;
        let c = lock(&app.store).candidate()?;
        if let Some(e) = c.problems().into_iter().find(|p| p.starts_with("email")) {
            return Err(refused(e));
        }
        let password = lock(&app.accounts).password_of(Service::Email)?;
        let result = mail::send(&c.email, &password, &c.hostname.to_string(), "Test", "This is a test of the alerts by email.");
        ok(result.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e))?)
    })
    .await
}

async fn set_ospf_password<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<BindPassword>) -> Reply {
    set_password_of(app, admin, body, Service::Ospf, "set OSPF password").await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestLdap {
    user: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    key: String,
}

async fn threats<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin, f: Result<Query<ids::Filter>, QueryRejection>) -> Reply {
    let Query(f) = f?;
    blocking(&app, move |app| ok(ids::search(&app.threats(), &f).map_err(refused)?)).await
}

async fn detection<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let c = lock(&app.store).running()?;
        ok(ids::status(&c, &lock(&app.rules)))
    })
    .await
}

async fn fetch_rules<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.policy()?;
    blocking(&app, move |app| {
        let c = lock(&app.store).running()?;
        if !ids::is_on(&c) {
            return Err(ApiError::new(StatusCode::CONFLICT, "detection is off, see Policies > Detection"));
        }
        admin.audit(app, "fetch detection rules", "")?;
        let result = ids::fetch(&c);
        *lock(&app.rules) = result;
        ok(json!({}))
    })
    .await
}

async fn address_lists<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let c = lock(&app.store).running()?;
        ok(lists::status(&c, lists::DIR.as_ref(), &lock(&app.lists)))
    })
    .await
}

async fn fetch_list<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(id): Path<String>) -> Reply {
    if !admin.rights.edit.contains(&access::Area::Objects) {
        return Err(ApiError::forbidden("this needs the right to edit objects"));
    }
    blocking(&app, move |app| {
        let c = lock(&app.store).running()?;
        let all = lists::status(&c, lists::DIR.as_ref(), &Attempts::new());
        let l = all.into_iter().find(|l| l.id.to_string() == id).ok_or(ApiError::new(StatusCode::NOT_FOUND, "there is no such list"))?;
        admin.audit(app, "fetch address list", &l.name)?;
        let result = lists::fetch(lists::DIR.as_ref(), &l.id, &l.url);
        lock(&app.lists).insert(l.id, result);
        ok(json!({}))
    })
    .await
}

async fn blocked<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let spared = guard::spared(&lock(&app.store).running()?);
        let all = lock(&app.accounts).blocks(now())?;
        let list = all.iter().map(|b| {
            let dropped = guard::range(&b.address).is_some_and(|r| !guard::is_spared(&spared, r));
            json!({"address": b.address, "reason": b.reason, "source": b.source, "until": b.until, "blocked": dropped})
        });
        ok(list.collect::<Vec<_>>())
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    address: String,
    hours: u32,
    reason: String,
}

/// An address or a network.
fn any_network(text: &str) -> Result<Cidr, ApiError> {
    let text = if text.contains('/') { text.to_string() } else { format!("{text}/32") };
    text.parse().map_err(|e: String| ApiError::new(StatusCode::BAD_REQUEST, e))
}

/// As the list has it.
fn listed(c: Cidr) -> String {
    if c.len == 32 { c.addr.to_string() } else { c.network().to_string() }
}

async fn block<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<Block>) -> Reply {
    admin.policy()?;
    let Json(b) = body?;
    let bad = |text: &str| Err(ApiError::new(StatusCode::BAD_REQUEST, text));
    let address = any_network(&b.address)?;
    if !(1..=8760).contains(&b.hours) {
        return bad("the time must be 1 to 8760 hours");
    }
    if address.len < 8 {
        return bad("this network is too large");
    }
    if b.reason.trim().is_empty() || b.reason.len() > 200 || b.reason.contains(char::is_control) {
        return bad("a short reason is needed");
    }
    let address = listed(address);
    blocking(&app, move |app| {
        admin.audit(app, "block address", &format!("{address} for {} h: {}", b.hours, b.reason))?;
        let until = now() + u64::from(b.hours) * 3600;
        let block = guard::Block { address, reason: b.reason, source: guard::Source::Administrator, until };
        ok(lock(&app.accounts).block(&block, now())?)
    })
    .await
}

async fn unblock<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(address): Path<String>) -> Reply {
    admin.policy()?;
    let address = listed(any_network(&address)?);
    blocking(&app, move |app| {
        admin.audit(app, "unblock address", &address)?;
        let c = lock(&app.store).running()?;
        let there = guard::unblock(&c, &app.accounts, &address).map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if there { ok(json!({})) } else { Err(ApiError::new(StatusCode::NOT_FOUND, "this address is not on the list")) }
    })
    .await
}

/// Which private keys are here, and which certificates of the candidate need
/// them. The keys themselves never leave.
async fn keys<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let config = lock(&app.store).candidate()?;
        let of = |x: &Certificate| tls::certificate_key_id(&x.chain).unwrap_or_default();
        let ids: Vec<_> = lock(&app.accounts).keys()?.into_keys().collect();
        let certificates: Vec<_> = config.certificates.iter().map(|x| json!({"id": x.id, "name": x.name, "key": of(x)})).collect();
        ok(json!({"keys": ids, "certificates": certificates}))
    })
    .await
}

async fn add_key<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<Key>) -> Reply {
    admin.network()?;
    let Json(k) = body?;
    let (id, pem) = tls::read_key(&k.key).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    blocking(&app, move |app| {
        admin.audit(app, "add private key", &id)?;
        let mut store = lock(&app.store);
        let mut accounts = lock(&app.accounts);
        accounts.add_key(&id, &pem)?;
        store.system().set_secrets(accounts.secrets()?);
        ok(json!({"id": id}))
    })
    .await
}

async fn delete_key<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(id): Path<String>) -> Reply {
    admin.network()?;
    blocking(&app, move |app| {
        let mut store = lock(&app.store);
        let running = store.running()?;
        if proxy::used_certificates(&running).any(|x| tls::certificate_key_id(&x.chain).is_ok_and(|k| k == id)) {
            return Err(ApiError::new(StatusCode::CONFLICT, "a site uses this key"));
        }
        admin.audit(app, "delete private key", &id)?;
        let mut accounts = lock(&app.accounts);
        accounts.delete_key(&id)?;
        store.system().set_secrets(accounts.secrets()?);
        ok(())
    })
    .await
}

/// Looks up a user with the settings of the candidate, before they count.
async fn test_ldap<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<TestLdap>) -> Reply {
    admin.superuser()?;
    let Json(t) = body?;
    let user = t.user.clone();
    let (config, secret) = blocking(&app, move |app| {
        admin.audit(app, "test LDAP", &user)?;
        Ok((lock(&app.store).candidate()?, lock(&app.accounts).password_of(Service::Ldap)?))
    })
    .await?;
    if config.ldap.servers.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "there are no servers"));
    }
    match directory::find(&config.ldap, &secret, &t.user, None).await {
        Ok(f) => ok(json!({"dn": f.dn, "role": directory::role(&f.groups, &config.ldap_groups), "groups": f.groups})),
        Err(directory::Error::WrongLogin) => Err(ApiError::new(StatusCode::NOT_FOUND, "the directory answers, but has no such user")),
        Err(directory::Error::Failed(e)) => Err(ApiError::new(StatusCode::BAD_GATEWAY, e)),
    }
}

async fn status<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let s = lock(&app.store).state();
        let alerts = lock(&app.alerts).active().len();
        let pair = lock(&app.pair).status.clone();
        let ha = pair.configured.then(|| json!({"active": pair.report.active, "hostname": pair.report.hostname, "changes_belong_to": pair.changes_belong_to()}));
        ok(json!({"ha": ha, "running": s.running, "undo_at": s.pending.map(|p| p.until), "now": now(), "alerts": alerts, "release": release::running()}))
    })
    .await
}

async fn health<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let config = lock(&app.store).running()?;
        let alerts = lock(&app.alerts).active();
        ok(json!({"alerts": alerts, "syslog": app.syslog.status(), "reading": Reading::take(&config, &app.data)}))
    })
    .await
}

/// For Prometheus, with an API token.
async fn metrics<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let mut store = lock(&app.store);
        let (config, version, active) = (store.running()?, store.state().running, store.system().active());
        drop(store);
        let alerts = lock(&app.alerts).active().len();
        let hits = system::hits().unwrap_or_default();
        let text = health::metrics(&config, version, active, &Reading::take(&config, &app.data), alerts, &hits, &app.syslog.status());
        Ok(([(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4"))], text).into_response())
    })
    .await
}

async fn interfaces<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |_| ok(system::adapters().map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?)).await
}

async fn ospf<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let (c, active) = {
            let mut store = lock(&app.store);
            (store.running()?, store.system().active())
        };
        let set = !lock(&app.accounts).password_of(Service::Ospf)?.is_empty();
        let on = active && !c.ospf_interfaces.is_empty();
        let failed = |e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e);
        let (neighbours, routes) = if on { system::ospf_state().map_err(failed)? } else { Default::default() };
        ok(json!({"running": on, "password_set": set, "neighbours": neighbours, "routes": routes}))
    })
    .await
}

async fn vpn<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let failed = |e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e);
        let c = lock(&app.store).running()?;
        let key = lock(&app.accounts).vpn_key()?;
        let c = devices::with_devices(&c, &lock(&app.accounts).devices()?);
        let seen = if c.tunnels.is_empty() { HashMap::new() } else { system::vpn_peers().map_err(failed)? };
        ok(json!({"public_key": wireguard::public_key(&key).map_err(failed)?, "peers": wireguard::status(&c, &seen, now())}))
    })
    .await
}

async fn traffic<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin, filter: Result<Query<Filter>, QueryRejection>) -> Reply {
    let Query(f) = filter?;
    blocking(&app, move |app| ok(logs::search(&app.logs(), &f).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?)).await
}

async fn open_sessions<A: Apply + Send + 'static>(
    State(app): Ctx<A>,
    _: Admin,
    filter: Result<Query<sessions::Filter>, QueryRejection>,
) -> Reply {
    let Query(f) = filter?;
    blocking(&app, move |app| ok(sessions::list(&app.logs(), &f).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndSessions {
    ids: HashSet<u32>,
}

/// Returns how many were ended. Those that are gone already do not count.
async fn end_sessions<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<EndSessions>) -> Reply {
    admin.policy()?;
    let Json(b) = body?;
    if b.ids.is_empty() || b.ids.len() > 1000 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "choose 1 to 1000 sessions"));
    }
    blocking(&app, move |app| {
        let failed = |e: std::io::Error| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("open sessions: {e}"));
        let chosen = sessions::find(&b.ids).map_err(failed)?;
        for s in &chosen {
            admin.audit(app, "end session", &s.to_string())?;
            sessions::end(s).map_err(failed)?;
        }
        ok(json!({"ended": chosen.len()}))
    })
    .await
}

async fn requests<A: Apply + Send + 'static>(
    State(app): Ctx<A>,
    _: Admin,
    filter: Result<Query<crate::requests::Filter>, QueryRejection>,
) -> Reply {
    let Query(f) = filter?;
    blocking(&app, move |app| ok(crate::requests::search(&app.requests(), &f).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?))
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyTest {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: Protocol,
    port: Option<u16>,
    /// Use the rules of the candidate. The routes are always the current ones.
    #[serde(default)]
    candidate: bool,
    /// Name of a protocol or service from the catalog.
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

/// What the policy test should take the session for.
fn known(t: &PolicyTest, c: &Config) -> Result<Option<Known>, String> {
    let text = |v: &Option<String>| v.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_ascii_lowercase);
    let (app, mut host) = (text(&t.app), text(&t.host));
    if app.is_none() && host.is_none() {
        return Ok(None);
    }
    let web = match (t.protocol, t.port) {
        (Protocol::Udp, _) => "quic",
        (_, Some(80)) => "http",
        _ => "ssl",
    };
    let mut protocol = web;
    if let Some(id) = app {
        let own = c.applications.iter().find(|a| a.id.to_string() == id).map(|a| a.domains.first().map(Domain::to_string));
        let domain = match (own, CATALOG.app(&id)) {
            (Some(domain), _) => domain,
            (None, Some(a)) => {
                if a.domains.is_empty() {
                    protocol = a.id;
                }
                a.domains.first().map(|d| d.to_string())
            }
            (None, None) => return Err(format!("{id:?} is not in the list of applications")),
        };
        host = host.or(domain.map(|d| d.to_ascii_lowercase()));
    }
    Ok(Some(Classes::new(c).known(protocol, host.as_deref())))
}

/// The built-in applications and categories that rules can name.
async fn catalog<A: Apply + Send + 'static>(State(_): Ctx<A>, _: Admin) -> Reply {
    ok(json!({"apps": CATALOG.apps, "categories": CATALOG.categories().collect::<Vec<_>>()}))
}

async fn policy_test<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin, q: Result<Query<PolicyTest>, QueryRejection>) -> Reply {
    let Query(t) = q?;
    blocking(&app, move |app| {
        let store = lock(&app.store);
        let config = if t.candidate { store.candidate()? } else { store.running()? };
        drop(store);
        let leases = leases::read(leases::DIR.as_ref(), now()).unwrap_or_default();
        let app = known(&t, &config).map_err(refused)?;
        let question = Question { source: t.source, destination: t.destination, protocol: t.protocol, port: t.port, app };
        let answer = lookup::answer(
            &config,
            &leases::members(&config, &leases),
            &lists::read(&config, lists::DIR.as_ref()),
            question,
            system::route,
        );
        ok(answer.map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?)
    })
    .await
}

/// Packets can hold passwords, so this is not for every role.
async fn packet_capture<A: Apply + Send + 'static>(
    State(app): Ctx<A>,
    admin: Admin,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    q: Result<Query<capture::Request>, QueryRejection>,
) -> Reply {
    admin.superuser()?;
    let Query(r) = q?;
    let bad = |text: &str| ApiError::new(StatusCode::BAD_REQUEST, text);
    if !(1..=capture::MAX_SECONDS).contains(&r.seconds) {
        return Err(bad("seconds must be 1 to 600"));
    }
    let wanted = r.clone();
    blocking(&app, move |app| {
        let all = system::adapters().map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if !all.iter().any(|a| a.name == wanted.interface) {
            return Err(bad("there is no such interface"));
        }
        let text = |v: Option<String>| v.unwrap_or_else(|| "any".into());
        let detail = format!(
            "{} host {} port {} for {} s",
            wanted.interface,
            text(wanted.host.map(|h| h.to_string())),
            text(wanted.port.map(|p| p.to_string())),
            wanted.seconds
        );
        admin.audit(app, "packet capture", &detail)
    })
    .await?;
    let body = capture::start(&r, client).map_err(|e| ApiError::new(StatusCode::CONFLICT, e))?;
    let name = HeaderValue::from_static("attachment; filename=\"capture.pcap\"");
    let kind = HeaderValue::from_static("application/vnd.tcpdump.pcap");
    Ok(([(header::CONTENT_TYPE, kind), (header::CONTENT_DISPOSITION, name)], body).into_response())
}

async fn dhcp_leases<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |_| ok(leases::read(leases::DIR.as_ref(), now()).map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?))
        .await
}

/// Sessions per rule since boot, by rule id.
async fn hits<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |_| {
        let all = system::hits().map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        ok(all.iter().filter_map(|(k, n)| Some((k.strip_prefix("rule_")?, n))).collect::<HashMap<_, _>>())
    })
    .await
}

/// First and last use of each rule, also from before a restart.
async fn rule_usage<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| ok(usage::read(&app.usage()).map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?)).await
}

/// Sums over the traffic log.
async fn traffic_activity<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin, filter: Result<Query<Filter>, QueryRejection>) -> Reply {
    /// One at a time, since each reads a large part of the log.
    static ONE: Mutex<()> = Mutex::new(());
    let Query(f) = filter?;
    blocking(&app, move |app| {
        let _one = lock(&ONE);
        ok(activity::read(&app.logs(), &f, now()).map_err(refused)?)
    })
    .await
}

fn etag(c: &Config) -> Result<String, ApiError> {
    let hash = Sha256::digest(serde_json::to_vec(c)?);
    Ok(format!("\"{}\"", hash[..16].iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

async fn candidate<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let c = lock(&app.store).candidate()?;
        Ok(([(header::ETAG, etag(&c)?)], Json(c)).into_response())
    })
    .await
}

/// Needs `If-Match`, so two administrators cannot overwrite each other.
async fn edit<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, headers: HeaderMap, body: Body<Config>) -> Reply {
    admin.may_edit_something()?;
    let Json(next) = body?;
    blocking(&app, move |app| {
        let mut store = lock(&app.store);
        let current = store.candidate()?;
        if headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) != Some(&etag(&current)?) {
            return Err(ApiError::new(StatusCode::PRECONDITION_FAILED, "someone else changed the candidate, load it again"));
        }
        admin.may_change(&current, &next)?;
        admin.audit(app, "edit candidate", "")?;
        store.set_candidate(&next)?;
        Ok(([(header::ETAG, etag(&next)?)], Json(json!({}))).into_response())
    })
    .await
}

async fn discard<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    blocking(&app, move |app| {
        let mut store = lock(&app.store);
        admin.may_edit_something()?;
        admin.may_change(&store.candidate()?, &store.running()?)?;
        admin.audit(app, "discard candidate", "")?;
        ok(store.discard()?)
    })
    .await
}

async fn candidate_diff<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| {
        let store = lock(&app.store);
        ok(diff(&store.running()?, &store.candidate()?)?)
    })
    .await
}

async fn problems<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| ok(lock(&app.store).candidate()?.problems())).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    #[serde(default)]
    comment: String,
    /// Undo the commit after this time unless it is confirmed.
    undo_after_seconds: Option<u64>,
}

async fn commit<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<Commit>) -> Reply {
    let Json(c) = body?;
    if c.undo_after_seconds.is_some_and(|s| !(10..=3600).contains(&s)) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "undo_after_seconds must be 10 to 3600"));
    }
    blocking(&app, move |app| {
        let mut store = lock(&app.store);
        admin.may_edit_something()?;
        admin.may_change(&store.running()?, &store.candidate()?)?;
        lock(&app.pair).status.may_commit(&store.running()?, &store.candidate()?).map_err(|e| ApiError::new(StatusCode::CONFLICT, e))?;
        admin.audit(app, "commit", &c.comment)?;
        match store.commit(&admin.account.name, &c.comment, now(), c.undo_after_seconds.map(Duration::from_secs)) {
            Ok(n) => ok(json!({"version": n})),
            Err(e) => {
                admin.audit(app, "commit failed", &e.to_string())?;
                Err(e.into())
            }
        }
    })
    .await
}

async fn confirm<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    blocking(&app, move |app| {
        admin.may_edit_something()?;
        admin.audit(app, "confirm commit", "")?;
        ok(lock(&app.store).confirm()?)
    })
    .await
}

async fn versions<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |app| ok(lock(&app.store).history()?)).await
}

async fn version<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin, Path(n): Path<u32>) -> Reply {
    blocking(&app, move |app| ok(lock(&app.store).version(n)?)).await
}

async fn load<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(n): Path<u32>) -> Reply {
    blocking(&app, move |app| {
        let mut store = lock(&app.store);
        admin.may_edit_something()?;
        admin.may_change(&store.candidate()?, &store.version(n)?.config)?;
        admin.audit(app, "load version", &n.to_string())?;
        ok(store.load(n)?)
    })
    .await
}

async fn releases<A: Apply + Send + 'static>(State(app): Ctx<A>, _: Admin) -> Reply {
    blocking(&app, |_| ok(release::list())).await
}

/// One change of the installed releases at a time.
static RELEASES: Semaphore = Semaphore::const_new(1);

fn change_releases() -> Result<SemaphorePermit<'static>, ApiError> {
    RELEASES.try_acquire().map_err(|_| ApiError::new(StatusCode::CONFLICT, "another release is being installed"))
}

/// Parts of an upload, read outside the async threads.
struct Upload {
    from: mpsc::Receiver<io::Result<Bytes>>,
    part: Bytes,
}

impl Read for Upload {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        while self.part.is_empty() {
            match self.from.blocking_recv() {
                Some(part) => self.part = part?,
                None => return Ok(0),
            }
        }
        let n = to.len().min(self.part.len());
        to[..n].copy_from_slice(&self.part.split_to(n));
        Ok(n)
    }
}

/// The body is the upgrade file.
async fn install_release<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: HttpBody) -> Reply {
    admin.superuser()?;
    let permit = change_releases()?;
    let bad = |e: String| ApiError::new(StatusCode::BAD_REQUEST, e);
    let file = app.data.join("upgrade.part");
    let (to, from) = mpsc::channel(4);
    let target = file.clone();
    let received = tokio::task::spawn_blocking(move || {
        let keys = std::env::var("PHOENIX_UPGRADE_KEYS").ok().and_then(|p| fs::read_to_string(p).ok()).unwrap_or_default();
        release::receive(Upload { from, part: Bytes::new() }, &keys, &target)
    });
    let (mut stream, mut size) = (body.into_data_stream(), 0);
    while let Some(part) = stream.next().await {
        size += part.as_ref().map_or(0, |p| p.len() as u64);
        let stop = part.is_err() || size > release::MAX_BYTES;
        // Also reads to the end after a refusal, because browsers only show
        // the answer then.
        let _ = to.send(part.map_err(io::Error::other)).await;
        if stop {
            break;
        }
    }
    drop(to);
    let received = received.await.map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    blocking(&app, move |app| {
        let _permit = permit;
        let result = received.and_then(|m| {
            let text = format!("version {}", m.version);
            lock(&app.accounts).audit(&admin.account.name, &admin.source, "install release", &text).map_err(|e| e.to_string())?;
            release::install(&m, &file, &app.data).map(|()| m.version)
        });
        let _ = fs::remove_file(&file);
        match result {
            Ok(version) => ok(json!({"version": version})),
            Err(e) => {
                admin.audit(app, "install release failed", &e)?;
                Err(bad(e))
            }
        }
    })
    .await
}

async fn choose_release<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(n): Path<u32>) -> Reply {
    admin.superuser()?;
    let permit = change_releases()?;
    blocking(&app, move |app| {
        let _permit = permit;
        admin.audit(app, "choose release", &n.to_string())?;
        ok(release::choose(n, &app.data).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?)
    })
    .await
}

/// Restarts the whole machine.
async fn restart<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    let _permit = change_releases()?;
    blocking(&app, move |app| {
        admin.audit(app, "restart", "")?;
        ok(system::restart().map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?)
    })
    .await
}

async fn admins<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, |app| ok(lock(&app.accounts).list()?)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAdmin {
    role: String,
    password: Option<String>,
}

fn known_role(role: &str, c: &Config) -> Result<(), ApiError> {
    if c.has_role(role) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::BAD_REQUEST, "there is no such role in the running configuration"))
    }
}

async fn set_admin<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(name): Path<String>, body: Body<SetAdmin>) -> Reply {
    admin.superuser()?;
    let Json(s) = body?;
    blocking(&app, move |app| {
        let running = lock(&app.store).running()?;
        known_role(&s.role, &running)?;
        admin.audit(app, "set administrator", &format!("{name} {}", s.role))?;
        ok(lock(&app.accounts).set(&name, &s.role, s.password.as_deref())?)
    })
    .await
}

async fn delete_admin<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(name): Path<String>) -> Reply {
    admin.superuser()?;
    blocking(&app, move |app| {
        admin.audit(app, "delete administrator", &name)?;
        ok(lock(&app.accounts).delete(&name)?)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnPassword {
    current: String,
    new: String,
}

/// Ends all sessions of this administrator, including the current one.
async fn own_password<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, body: Body<OwnPassword>) -> Reply {
    let Json(p) = body?;
    blocking(&app, move |app| {
        admin.audit(app, "change own password", "")?;
        let mut a = lock(&app.accounts);
        let bad = |text| ApiError::new(StatusCode::BAD_REQUEST, text);
        if !a.is_local(&admin.account.name)? {
            return Err(bad("this account has no password here"));
        }
        // Wrong guesses count like failed logins.
        a.attempt(&admin.source, now())?;
        a.check_password(&admin.account.name, &p.current).map_err(|e| match e {
            accounts::Error::WrongLogin => bad("the current password is wrong"),
            e => e.into(),
        })?;
        a.forgive(&admin.source);
        ok(a.set(&admin.account.name, &admin.account.role, Some(&p.new))?)
    })
    .await
}

async fn tokens<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, |app| ok(lock(&app.accounts).tokens()?)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetToken {
    role: String,
}

async fn set_token<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(name): Path<String>, body: Body<SetToken>) -> Reply {
    admin.superuser()?;
    let Json(s) = body?;
    blocking(&app, move |app| {
        let running = lock(&app.store).running()?;
        known_role(&s.role, &running)?;
        admin.audit(app, "set token", &format!("{name} {}", s.role))?;
        ok(json!({"token": lock(&app.accounts).set_token(&name, &s.role)?}))
    })
    .await
}

async fn delete_token<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin, Path(name): Path<String>) -> Reply {
    admin.superuser()?;
    blocking(&app, move |app| {
        admin.audit(app, "delete token", &name)?;
        ok(lock(&app.accounts).delete_token(&name)?)
    })
    .await
}

async fn audit_log<A: Apply + Send + 'static>(State(app): Ctx<A>, admin: Admin) -> Reply {
    admin.superuser()?;
    blocking(&app, |app| ok(lock(&app.accounts).audit_log(500)?)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body as HttpBody, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    struct Fake;
    impl Apply for Fake {
        fn check(&mut self, _: &Config) -> Result<(), String> {
            Ok(())
        }
        fn apply(&mut self, _: &Config) -> Result<(), String> {
            Ok(())
        }
    }

    const PW: &str = "correct horse battery";

    struct Client {
        app: Router,
        cookie: String,
    }

    impl Client {
        async fn call(&self, method: &str, path: &str, body: Value, tag: &str) -> (u16, Value, HeaderMap) {
            let from: SocketAddr = "192.0.2.1:1000".parse().unwrap();
            let r = Request::builder()
                .method(method)
                .uri(format!("/api/v1/{path}"))
                .header("content-type", "application/json")
                .header(if self.cookie.starts_with("Bearer") { "authorization" } else { "cookie" }, &self.cookie)
                .header("if-match", tag)
                .extension(ConnectInfo(from))
                .body(HttpBody::from(body.to_string()))
                .unwrap();
            let r = self.app.clone().oneshot(r).await.unwrap();
            let (code, headers) = (r.status().as_u16(), r.headers().clone());
            let b = to_bytes(r.into_body(), usize::MAX).await.unwrap();
            (code, serde_json::from_slice(&b).unwrap_or(Value::Null), headers)
        }

        #[track_caller]
        fn expect(&self, want: u16, method: &'static str, path: &str, body: Value) -> impl Future<Output = Value> {
            let (at, path) = (std::panic::Location::caller(), path.to_string());
            async move {
                let (got, v, _) = self.call(method, &path, body, "").await;
                assert_eq!(got, want, "{method} {path} at {at}: {v}");
                v
            }
        }

        async fn put(&self, want: u16, change: impl FnOnce(&mut Value)) {
            let (_, mut c, h) = self.call("GET", "candidate", Value::Null, "").await;
            change(&mut c);
            let (got, v, _) = self.call("PUT", "candidate", c, h["etag"].to_str().unwrap()).await;
            assert_eq!(got, want, "{v}");
        }

        async fn login(app: &Router, user: &str) -> Client {
            let mut c = Client { app: app.clone(), cookie: String::new() };
            let (code, _, h) = c.call("POST", "login", json!({"user": user, "password": PW}), "").await;
            assert_eq!(code, 200);
            let set = h["set-cookie"].to_str().unwrap();
            assert!(set.contains("HttpOnly; Secure; SameSite=Strict"));
            c.cookie = set.split(';').next().unwrap().into();
            c
        }
    }

    fn from_base32(s: &str) -> Vec<u8> {
        let bits: Vec<u8> = s
            .bytes()
            .map(|c| if c < b'A' { c - b'2' + 26 } else { c - b'A' })
            .flat_map(|v| (0..5).rev().map(move |i| v >> i & 1))
            .collect();
        bits.as_chunks::<8>().0.iter().map(|c| c.iter().fold(0, |n, b| n << 1 | b)).collect()
    }

    #[test]
    fn several_cookies() {
        let mut h = HeaderMap::new();
        assert_eq!(token(&h, true), None);
        h.append(header::COOKIE, "x=1; phoenix_session=a".parse().unwrap());
        h.append(header::COOKIE, "phoenix_portal=b".parse().unwrap());
        assert_eq!((token(&h, false), token(&h, true)), (Some("a"), Some("b")));
    }

    #[tokio::test]
    async fn private_keys() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Fake, Config::empty("phoenix".parse().unwrap())).unwrap();
        let mut a = Accounts::open(&dir.path().join("state.db"), Arc::default()).unwrap();
        a.set("root", "superuser", Some(PW)).unwrap();
        a.set("view", "readonly", Some(PW)).unwrap();
        let app = router(Arc::new(App {
            store: store.into(),
            accounts: a.into(),
            data: dir.path().into(),
            syslog: Arc::default(),
            mailer: Mailer::default(),
            lists: Mutex::default(),
            rules: Mutex::default(),
            alerts: Mutex::default(),
            pair: Mutex::default(),
        }));
        let made = rcgen::generate_simple_self_signed(vec!["www.example.com".into()]).unwrap();
        let root = Client::login(&app, "root").await;
        let view = Client::login(&app, "view").await;
        let key = json!({"key": made.signing_key.serialize_pem()});
        view.expect(403, "POST", "keys", key.clone()).await;
        root.expect(400, "POST", "keys", json!({"key": "x"})).await;
        let id = root.expect(200, "POST", "keys", key).await["id"].as_str().unwrap().to_string();
        assert_eq!(root.expect(200, "GET", "keys", Value::Null).await, json!({"keys": [id], "certificates": []}));
        view.expect(403, "DELETE", &format!("keys/{id}"), Value::Null).await;
        root.expect(200, "DELETE", &format!("keys/{id}"), Value::Null).await;
        assert_eq!(root.expect(200, "GET", "keys", Value::Null).await["keys"], json!([]));
    }

    #[tokio::test]
    async fn vpn_portal() {
        const KEYS: [&str; 3] = [
            "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
            "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=",
            "gN65BkIKy1eCE9pP1wdc8ROUtkHLF2PfAqYdyYBz6EA=",
        ];
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Fake, Config::empty("phoenix".parse().unwrap())).unwrap();
        let mut a = Accounts::open(&dir.path().join("state.db"), Arc::default()).unwrap();
        for (name, role) in [("root", "superuser"), ("ann", "vpn"), ("view", "readonly")] {
            a.set(name, role, Some(PW)).unwrap();
        }
        let api_token = a.set_token("ci", "superuser").unwrap();
        let state = Arc::new(App {
            store: store.into(),
            accounts: a.into(),
            data: dir.path().into(),
            syslog: Arc::default(),
            mailer: Mailer::default(),
            lists: Mutex::default(),
            rules: Mutex::default(),
            alerts: Mutex::default(),
            pair: Mutex::default(),
        });
        let (app, portal) = (router(state.clone()), portal_router(state.clone()));
        let nobody = |app: &Router| Client { app: app.clone(), cookie: String::new() };
        let ann = json!({"user": "ann", "password": PW});
        nobody(&portal).expect(403, "POST", "login", ann.clone()).await;
        nobody(&portal).expect(401, "GET", "devices", Value::Null).await;

        let root = Client::login(&app, "root").await;
        let on = |c: &mut Value| {
            c["zones"] = json!([{"id": "vpn", "name": "VPN"}]);
            c["tunnels"] = json!([{"name": "wg0", "zone": "vpn", "address": "10.8.0.1/24", "port": 51820}]);
            c["peers"] = json!([{"id": "a", "name": "Branch", "tunnel": "wg0", "public_key": KEYS[0], "networks": ["10.8.0.2/32"]}]);
            c["portal"] = json!({"tunnel": "wg0", "endpoint": "vpn.example.com", "max_devices": 1});
        };
        root.put(200, on).await;
        root.expect(200, "POST", "commit", json!({})).await;

        // Each login counts only where it was made.
        nobody(&app).expect(403, "POST", "login", ann).await;
        let ann = Client::login(&portal, "ann").await;
        let elsewhere = Client { app: app.clone(), cookie: ann.cookie.replace(PORTAL_COOKIE, COOKIE) };
        elsewhere.expect(401, "GET", "candidate", Value::Null).await;
        let elsewhere = Client { app: portal.clone(), cookie: root.cookie.replace(COOKIE, PORTAL_COOKIE) };
        elsewhere.expect(401, "GET", "devices", Value::Null).await;
        Client { app: portal.clone(), cookie: format!("Bearer {api_token}") }.expect(401, "GET", "devices", Value::Null).await;
        for path in ["candidate", "admins", "audit", "vpn"] {
            assert_eq!(ann.call("GET", path, Value::Null, "").await.0, 404, "{path}");
        }

        let all = ann.expect(200, "GET", "devices", Value::Null).await;
        assert_eq!((&all["endpoint"], &all["devices"]), (&json!("vpn.example.com:51820"), &json!([])));
        for (name, key) in [("", KEYS[1]), ("a\nb", KEYS[1]), ("Phone", KEYS[0])] {
            ann.expect(400, "POST", "devices", json!({"name": name, "public_key": key})).await;
        }
        ann.expect(422, "POST", "devices", json!({"name": "Phone", "public_key": "x"})).await;
        let phone = ann.expect(200, "POST", "devices", json!({"name": "Phone", "public_key": KEYS[1]})).await;
        assert_eq!(phone["address"], "10.8.0.3");
        ann.expect(400, "POST", "devices", json!({"name": "Laptop", "public_key": KEYS[2]})).await;

        // Nobody sees or removes the devices of others.
        let path = format!("devices/{}", phone["id"].as_str().unwrap());
        let view = Client::login(&portal, "view").await;
        view.expect(400, "POST", "devices", json!({"name": "Mine", "public_key": KEYS[1]})).await;
        assert_eq!(view.expect(200, "GET", "devices", Value::Null).await["devices"], json!([]));
        view.expect(404, "DELETE", &path, Value::Null).await;
        let view = Client::login(&app, "view").await;
        assert_eq!(view.expect(200, "GET", "devices", Value::Null).await[0]["owner"], "ann");
        view.expect(403, "DELETE", &path, Value::Null).await;
        root.expect(200, "DELETE", &path, Value::Null).await;
        assert_eq!(ann.expect(200, "GET", "devices", Value::Null).await["devices"], json!([]));

        // Devices go with their owner.
        ann.expect(200, "POST", "devices", json!({"name": "Phone", "public_key": KEYS[1]})).await;
        root.expect(200, "DELETE", "admins/ann", Value::Null).await;
        ann.expect(401, "GET", "devices", Value::Null).await;
        assert_eq!(root.expect(200, "GET", "devices", Value::Null).await, json!([]));
    }

    #[tokio::test]
    async fn standby_takes_no_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Fake, Config::empty("phoenix".parse().unwrap())).unwrap();
        let mut a = Accounts::open(&dir.path().join("state.db"), Arc::default()).unwrap();
        a.set("root", "superuser", Some(PW)).unwrap();
        a.set("view", "readonly", Some(PW)).unwrap();
        let state = Arc::new(App {
            store: store.into(),
            accounts: a.into(),
            data: dir.path().into(),
            syslog: Arc::default(),
            mailer: Mailer::default(),
            lists: Mutex::default(),
            rules: Mutex::default(),
            alerts: Mutex::default(),
            pair: Mutex::default(),
        });
        let app = router(state.clone());
        let nobody = Client { app: app.clone(), cookie: String::new() };
        nobody.expect(401, "GET", "ha", Value::Null).await;
        nobody.expect(401, "POST", "ha/sync", json!({})).await;
        for path in ["ha/code", "ha/join", "ha/suspend"] {
            nobody.expect(401, "POST", path, json!({})).await;
            Client::login(&app, "view").await.expect(403, "POST", path, json!({})).await;
        }
        let root = Client::login(&app, "root").await;
        root.expect(400, "POST", "ha/code", json!({})).await;
        root.expect(400, "POST", "ha/suspend", json!({"suspended": true})).await;
        root.put(200, |c| c["hostname"] = json!("fw1")).await;

        let other = pair::Report { hostname: "fw2".into(), active: true, ..pair::Report::default() };
        {
            let s = &mut lock(&state.pair).status;
            (s.configured, s.paired) = (true, true);
            s.peer = Some(pair::Peer { report: other, seen: now(), on_link: true });
        }
        for (method, path) in [
            ("PUT", "candidate"),
            ("DELETE", "candidate"),
            ("POST", "commit"),
            ("POST", "versions/1/load"),
            ("PUT", "admins/eve"),
            ("DELETE", "admins/view"),
            ("PUT", "tokens/ci"),
            ("PUT", "me/password"),
            ("POST", "me/mfa"),
            ("PUT", "ldap/password"),
            ("PUT", "email/password"),
        ] {
            let e = root.expect(409, method, path, json!({})).await;
            assert!(e["error"].as_str().unwrap().ends_with("make changes on fw2"), "{e}");
        }
        assert_eq!(root.expect(200, "GET", "status", Value::Null).await["ha"]["changes_belong_to"], "fw2");
        root.expect(200, "GET", "candidate", Value::Null).await;
        let root = Client::login(&app, "root").await;
        root.expect(200, "POST", "logout", json!({})).await;

        // The other one is gone, so this one takes changes again.
        lock(&state.pair).status.peer.as_mut().unwrap().seen = 0;
        let root = Client::login(&app, "root").await;
        root.expect(200, "POST", "commit", json!({})).await;

        for _ in 0..5 {
            nobody.expect(400, "POST", "ha/accept", json!({"secret": "x", "fingerprint": [], "release": ""})).await;
        }
        nobody.expect(429, "POST", "ha/accept", json!({"secret": "x", "fingerprint": [], "release": ""})).await;
    }

    #[tokio::test]
    async fn roles_and_commits() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Fake, Config::empty("phoenix".parse().unwrap())).unwrap();
        let mut a = Accounts::open(&dir.path().join("state.db"), Arc::default()).unwrap();
        a.set("root", "superuser", Some(PW)).unwrap();
        a.set("view", "readonly", Some(PW)).unwrap();
        let app = router(Arc::new(App {
            store: store.into(),
            accounts: a.into(),
            data: dir.path().into(),
            syslog: Arc::default(),
            mailer: Mailer::default(),
            lists: Mutex::default(),
            rules: Mutex::default(),
            alerts: Mutex::default(),
            pair: Mutex::default(),
        }));

        let nobody = Client { app: app.clone(), cookie: format!("{COOKIE}=guess") };
        for p in [
            "me",
            "status",
            "candidate",
            "candidate/diff",
            "versions",
            "versions/1",
            "admins",
            "audit",
            "interfaces",
            "vpn",
            "devices",
            "ospf",
            "traffic",
            "hits",
            "usage",
            "activity",
            "health",
            "metrics",
            "releases",
            "leases",
            "policy-test",
            "apps",
            "capture",
        ] {
            nobody.expect(401, "GET", p, Value::Null).await;
        }
        let root = Client::login(&app, "root").await;
        let view = Client::login(&app, "view").await;

        // Roles come from the committed configuration.
        root.expect(400, "PUT", "admins/pol", json!({"role": "rules", "password": PW})).await;
        root.put(200, |c| c["roles"] = json!([{"id": "rules", "name": "Rules", "edit": ["policy", "objects"]}])).await;
        view.expect(403, "POST", "commit", json!({})).await;
        assert_eq!(root.expect(200, "POST", "commit", json!({"comment": "roles"})).await["version"], 1);
        root.expect(200, "PUT", "admins/pol", json!({"role": "rules", "password": PW})).await;
        let pol = Client::login(&app, "pol").await;

        // Each role can only touch its areas.
        let address = json!([{"id": "a", "name": "A", "type": "network", "value": "10.0.0.1"}]);
        view.put(403, |c| c["addresses"] = address.clone()).await;
        pol.put(403, |c| c["hostname"] = json!("mine")).await;
        pol.put(403, |c| c["roles"] = json!([])).await;
        pol.put(200, |c| c["addresses"] = address.clone()).await;
        pol.expect(403, "GET", "admins", Value::Null).await;
        pol.expect(403, "PUT", "admins/pol", json!({"role": "superuser"})).await;
        pol.expect(403, "GET", "audit", Value::Null).await;
        assert_eq!(view.expect(200, "GET", "candidate/diff", Value::Null).await[0]["op"], "added");

        // Someone else's edits in other areas cannot be slipped through.
        root.put(200, |c| c["hostname"] = json!("fw1")).await;
        pol.expect(403, "POST", "commit", json!({})).await;
        pol.expect(403, "DELETE", "candidate", Value::Null).await;

        // A stale or missing tag, broken values and broken references.
        root.expect(412, "PUT", "candidate", json!({"hostname": "x"})).await;
        let text = root.expect(422, "PUT", "candidate", json!({"hostname": "a b"})).await["error"].to_string();
        assert!(!text.contains("deserialize") && !text.contains("line"), "{text}");
        root.put(200, |c| c["policy"] = json!([])).await;
        root.put(200, |c| c["routes"] = json!([{"destination": "0.0.0.0/0", "gateway": "192.0.2.1"}])).await;
        assert_eq!(root.expect(422, "POST", "commit", json!({})).await["details"].as_array().unwrap().len(), 1);
        root.put(200, |c| c["routes"] = json!([])).await;

        root.expect(400, "POST", "commit", json!({"undo_after_seconds": 1})).await;
        root.expect(200, "POST", "commit", json!({"undo_after_seconds": 60})).await;
        assert!(root.expect(200, "GET", "status", Value::Null).await["undo_at"].is_u64());
        root.expect(409, "POST", "commit", json!({})).await;
        root.expect(200, "POST", "commit/confirm", json!({})).await;
        root.expect(409, "POST", "commit/confirm", json!({})).await;
        assert_eq!(view.expect(200, "GET", "versions", Value::Null).await.as_array().unwrap().len(), 2);
        pol.expect(403, "POST", "versions/1/load", json!({})).await;
        root.expect(200, "POST", "versions/1/load", json!({})).await;
        root.expect(404, "GET", "versions/9", Value::Null).await;

        for q in ["", "source=10.0.0.1&destination=x&protocol=tcp", "source=10.0.0.1&destination=10.0.0.2&protocol=gre"] {
            let e = view.expect(400, "GET", &format!("policy-test?{q}"), Value::Null).await;
            assert!(!e.to_string().contains("deserialize"), "{e}");
        }
        view.expect(403, "GET", "capture?interface=eth0", Value::Null).await;
        for q in ["interface=eth0&seconds=0", "interface=-r&seconds=1", "interface=eth0&host=a%20or%20b"] {
            root.expect(400, "GET", &format!("capture?{q}"), Value::Null).await;
        }

        // Tokens have the rights of their role and no password.
        view.expect(403, "PUT", "tokens/ci", json!({"role": "readonly"})).await;
        root.expect(400, "PUT", "tokens/ci", json!({"role": "nothing"})).await;
        let token = root.expect(200, "PUT", "tokens/ci", json!({"role": "readonly"})).await["token"].as_str().unwrap().to_string();
        let ci = Client { app: app.clone(), cookie: format!("Bearer {token}") };
        assert_eq!(ci.expect(200, "GET", "me", Value::Null).await["name"], "token:ci");
        ci.expect(403, "POST", "commit", json!({})).await;
        ci.expect(400, "PUT", "me/password", json!({"current": PW, "new": "a new long password"})).await;
        root.expect(200, "DELETE", "tokens/ci", Value::Null).await;
        ci.expect(401, "GET", "me", Value::Null).await;

        // Everyone may change their own password, knowing the old one.
        pol.expect(400, "PUT", "me/password", json!({"current": "wrong", "new": "a new long password"})).await;
        pol.expect(200, "PUT", "me/password", json!({"current": PW, "new": "a new long password"})).await;
        pol.expect(401, "GET", "me", Value::Null).await;
        root.expect(200, "PUT", "admins/pol", json!({"role": "rules", "password": PW})).await;
        let pol = Client::login(&app, "pol").await;

        root.expect(400, "DELETE", "admins/root", Value::Null).await;
        root.expect(200, "DELETE", "admins/view", Value::Null).await;
        view.expect(401, "GET", "me", Value::Null).await;
        pol.expect(200, "POST", "logout", json!({})).await;
        pol.expect(401, "GET", "me", Value::Null).await;
        // Whoever maps groups to roles could become superuser.
        root.put(200, |c| c["roles"][0]["edit"] = json!(["device"])).await;
        root.expect(200, "POST", "commit", json!({})).await;
        let pol = Client::login(&app, "pol").await;
        pol.put(200, |c| c["hostname"] = json!("fw2")).await;
        pol.put(403, |c| c["ldap_groups"] = json!([{"group": "cn=x", "role": "superuser"}])).await;
        root.put(200, |c| c["ldap"]["servers"] = json!(["127.0.0.1:1"])).await;
        root.expect(422, "POST", "commit", json!({})).await;
        root.put(200, |c| {
            c["ldap"]["bind_dn"] = json!("cn=fw");
            c["ldap"]["base_dn"] = json!("dc=x");
        })
        .await;
        pol.expect(403, "POST", "commit", json!({})).await;
        for (method, path, body) in [
            ("GET", "ldap/password", Value::Null),
            ("PUT", "ldap/password", json!({"password": "x"})),
            ("POST", "ldap/test", json!({"user": "x"})),
            ("GET", "email/password", Value::Null),
            ("PUT", "email/password", json!({"password": "x"})),
            ("POST", "email/test", json!({})),
            ("GET", "mfa", Value::Null),
            ("DELETE", "mfa/root", Value::Null),
        ] {
            pol.expect(403, method, path, body.clone()).await;
            nobody.expect(401, method, path, body).await;
        }
        root.expect(200, "PUT", "ldap/password", json!({"password": "very secret"})).await;
        assert_eq!(root.expect(200, "GET", "ldap/password", Value::Null).await, json!({"set": true}));
        root.expect(200, "POST", "commit", json!({})).await;

        // A dead directory stops nobody with a local account.
        nobody.expect(503, "POST", "login", json!({"user": "someone", "password": PW})).await;
        nobody.expect(401, "POST", "login", json!({"user": "root", "password": "wrong"})).await;
        let root = Client::login(&app, "root").await;

        let setup = root.expect(200, "POST", "me/mfa", json!({})).await;
        assert!(setup["url"].as_str().unwrap().contains(":root?secret=") && setup["qr"]["size"].as_i64().unwrap() > 20);
        root.expect(400, "PUT", "me/mfa", json!({"code": "nonsense"})).await;
        assert_eq!(root.expect(200, "GET", "me", Value::Null).await["mfa"], false);

        // Codes for everyone: people without one can only set it up.
        let token = root.expect(200, "PUT", "tokens/ci", json!({"role": "readonly"})).await["token"].as_str().unwrap().to_string();
        root.put(200, |c| c["require_codes"] = json!(true)).await;
        root.expect(200, "POST", "commit", json!({})).await;
        assert_eq!(root.expect(403, "GET", "status", Value::Null).await["codes_required"], true);
        assert_eq!(root.expect(200, "GET", "me", Value::Null).await["codes_required"], true);
        Client { app: app.clone(), cookie: format!("Bearer {token}") }.expect(200, "GET", "status", Value::Null).await;
        let key = root.expect(200, "POST", "me/mfa", json!({})).await["secret"].as_str().unwrap().to_string();
        root.expect(200, "PUT", "me/mfa", json!({"code": totp::code(&from_base32(&key), now() / totp::STEP_SECONDS)})).await;
        root.expect(200, "GET", "status", Value::Null).await;
        root.expect(400, "DELETE", "me/mfa", json!({"code": "000000"})).await;

        let log = root.expect(200, "GET", "audit", Value::Null).await.to_string();
        assert!(log.contains("commit failed") && !log.contains(PW) && !log.contains("very secret"), "{log}");
    }
}
