// Copyright 2026 Roy Woods
use crate::error::{ClinquiryError, Result};
use crate::procedures as proc;
use crate::service::Clinquiry;
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use minijinja::{context, Environment};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

type HmacSha256 = Hmac<Sha256>;
pub const MIN_SECRET_LENGTH: usize = 32;
const COOKIE: &str = "clinquiry_portal";

#[derive(Clone)]
pub struct PortalState {
    pub service: Clinquiry,
    pub secret: String,
    pub cookie_secure: bool,
    env: Arc<Environment<'static>>,
}

impl PortalState {
    pub fn new(service: Clinquiry, secret: String, cookie_secure: bool) -> Result<Self> {
        if secret.len() < MIN_SECRET_LENGTH {
            return Err(ClinquiryError::Value(format!(
                "portal secret key must be at least {MIN_SECRET_LENGTH} characters"
            )));
        }
        let mut env = Environment::new();
        env.set_loader(minijinja::path_loader(template_dir()));
        env.add_filter("title", |value: String| {
            value
                .split('_')
                .map(|part| {
                    let mut chars = part.chars();
                    match chars.next() {
                        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        });
        Ok(Self {
            service,
            secret,
            cookie_secure,
            env: Arc::new(env),
        })
    }
}

fn template_dir() -> std::path::PathBuf {
    let compiled = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("templates");
    if compiled.exists() {
        compiled
    } else {
        std::path::PathBuf::from("templates")
    }
}

fn static_css() -> &'static str {
    include_str!("../static/portal.css")
}

#[derive(Debug, Clone, Default)]
struct CookieSession {
    sid: String,
    csrf: String,
}

fn sign(secret: &str, payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(payload.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn encode_session(secret: &str, sess: &CookieSession) -> String {
    let payload = URL_SAFE_NO_PAD.encode(format!("{}|{}", sess.sid, sess.csrf));
    format!("{payload}.{}", sign(secret, &payload))
}

fn decode_session(secret: &str, raw: &str) -> Option<CookieSession> {
    let (payload, sig) = raw.split_once('.')?;
    let expected = sign(secret, payload);
    if expected.as_bytes().ct_eq(sig.as_bytes()).unwrap_u8() != 1 {
        return None;
    }
    let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    let (sid, csrf) = decoded.split_once('|')?;
    Some(CookieSession {
        sid: sid.to_string(),
        csrf: csrf.to_string(),
    })
}

fn cookie_from(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix(&format!("{COOKIE}=")) {
            return Some(value.to_string());
        }
    }
    None
}

fn set_cookie(secret: &str, sess: &CookieSession, secure: bool) -> String {
    let mut cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
        encode_session(secret, sess)
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn clear_cookie(secure: bool) -> String {
    let mut cookie = format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn new_token() -> String {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

fn apply_headers(mut response: Response, secure: bool) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        "Content-Security-Policy",
        HeaderValue::from_static(
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
        ),
    );
    headers.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if secure {
        headers.insert(
            "Strict-Transport-Security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

fn html_error(
    state: &PortalState,
    status: StatusCode,
    message: &str,
    user: Option<&Value>,
    endpoint: &str,
) -> Response {
    let body = render(
        state,
        "error.html",
        context! { message => message, user => user.cloned().unwrap_or(json!(null)), endpoint => endpoint, csrf_token => "" },
    )
    .unwrap_or_else(|_| format!("<p>{message}</p>"));
    apply_headers((status, Html(body)).into_response(), state.cookie_secure)
}

fn render(state: &PortalState, name: &str, ctx: minijinja::Value) -> Result<String> {
    state
        .env
        .get_template(name)
        .and_then(|t| t.render(ctx))
        .map_err(|e| ClinquiryError::Other(e.to_string()))
}

async fn load(state: &PortalState, headers: &HeaderMap) -> (CookieSession, Option<Value>) {
    let mut sess = cookie_from(headers)
        .and_then(|raw| decode_session(&state.secret, &raw))
        .unwrap_or_default();
    if sess.csrf.is_empty() {
        sess.csrf = new_token();
    }
    let user = proc::resolve_session(&state.service, Some(&sess.sid))
        .await
        .ok()
        .flatten();
    (sess, user)
}

fn csrf_ok(sess: &CookieSession, sent: &str) -> bool {
    !sess.csrf.is_empty() && sess.csrf.as_bytes().ct_eq(sent.as_bytes()).unwrap_u8() == 1
}

fn page(state: &PortalState, sess: &CookieSession, html: String) -> Response {
    let mut response = Html(html).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&set_cookie(&state.secret, sess, state.cookie_secure)).unwrap(),
    );
    apply_headers(response, state.cookie_secure)
}

fn redirect_with(state: &PortalState, sess: &CookieSession, location: &str) -> Response {
    let mut response = Redirect::to(location).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&set_cookie(&state.secret, sess, state.cookie_secure)).unwrap(),
    );
    apply_headers(response, state.cookie_secure)
}

async fn require_user(
    state: &PortalState,
    headers: &HeaderMap,
) -> std::result::Result<(CookieSession, Value), Response> {
    let (sess, user) = load(state, headers).await;
    match user {
        Some(user) => Ok((sess, user)),
        None => Err(redirect_with(state, &sess, "/login")),
    }
}

pub fn portal_router(state: Arc<PortalState>) -> Router {
    Router::new()
        .route("/static/portal.css", get(css))
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout))
        .route("/welcome", get(welcome))
        .route("/", get(main_page))
        .route("/patients/available", get(available))
        .route("/patients/requested", get(requested))
        .route("/appointments", get(appointments))
        .route("/patient/:patient_id/:tab", get(patient))
        .route("/query", get(query))
        .route("/me", get(me))
        .route("/help", get(help))
        .route("/help/login", get(login_help))
        .with_state(state)
}

async fn css(State(state): State<Arc<PortalState>>) -> Response {
    apply_headers(
        (
            [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
            static_css(),
        )
            .into_response(),
        state.cookie_secure,
    )
}

async fn login_get(State(state): State<Arc<PortalState>>, headers: HeaderMap) -> Response {
    let (sess, _) = load(&state, &headers).await;
    match render(
        &state,
        "login.html",
        context! { error => Option::<String>::None, user => Value::Null, endpoint => "login", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "login",
        ),
    }
}

#[derive(Deserialize)]
struct LoginForm {
    username: Option<String>,
    password: Option<String>,
    csrf_token: Option<String>,
}

async fn login_post(
    State(state): State<Arc<PortalState>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let (mut sess, _) = load(&state, &headers).await;
    if !csrf_ok(&sess, form.csrf_token.as_deref().unwrap_or("")) {
        return html_error(
            &state,
            StatusCode::BAD_REQUEST,
            "CSRF token missing or invalid",
            None,
            "login",
        );
    }
    let username: String = form.username.unwrap_or_default().chars().take(64).collect();
    let password = form.password.unwrap_or_default();
    match proc::ver_log(&state.service, &username, &password).await {
        Ok(Some(user)) => {
            sess.sid = proc::open_session(&state.service, user["user_id"].as_i64().unwrap_or(0))
                .await
                .unwrap_or_default();
            sess.csrf = new_token();
            redirect_with(&state, &sess, "/welcome")
        }
        _ => {
            let html = render(
                &state,
                "login.html",
                context! {
                    error => "Login failed. Check your user name and password.",
                    user => Value::Null,
                    endpoint => "login",
                    csrf_token => sess.csrf.clone()
                },
            )
            .unwrap_or_default();
            let mut response = page(&state, &sess, html);
            *response.status_mut() = StatusCode::UNAUTHORIZED;
            response
        }
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf_token: Option<String>,
}

async fn logout(
    State(state): State<Arc<PortalState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let (sess, user) = load(&state, &headers).await;
    if !csrf_ok(&sess, form.csrf_token.as_deref().unwrap_or("")) {
        return html_error(
            &state,
            StatusCode::BAD_REQUEST,
            "CSRF token missing or invalid",
            user.as_ref(),
            "logout",
        );
    }
    let username = user
        .as_ref()
        .and_then(|u| u["username"].as_str())
        .unwrap_or("-")
        .to_string();
    let _ = proc::close_session(&state.service, Some(&sess.sid), &username).await;
    let mut response = Redirect::to("/login").into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear_cookie(state.cookie_secure)).unwrap(),
    );
    apply_headers(response, state.cookie_secure)
}

async fn welcome(State(state): State<Arc<PortalState>>, headers: HeaderMap) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let me = proc::get_user_name(&state.service, user["username"].as_str().unwrap_or(""))
        .await
        .unwrap_or(json!({}));
    match render(
        &state,
        "welcome.html",
        context! { me => me, user => user, endpoint => "welcome", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "welcome",
        ),
    }
}

async fn main_page(State(state): State<Arc<PortalState>>, headers: HeaderMap) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let username = user["username"].as_str().unwrap_or("").to_string();
    let today = OffsetDateTime::now_utc().date().to_string();
    let me = proc::get_user_name(&state.service, &username)
        .await
        .unwrap_or(json!({}));
    let patients = proc::avaiblelist(&state.service, &username, 200)
        .await
        .unwrap_or_default();
    let appointments = proc::appointmentlist(&state.service, &username, Some(&today))
        .await
        .unwrap_or_default();
    match render(
        &state,
        "main.html",
        context! { me => me, patients => patients, appointments => appointments, today => today, user => user, endpoint => "main", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "main",
        ),
    }
}

async fn available(State(state): State<Arc<PortalState>>, headers: HeaderMap) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let patients = proc::avaiblelist(&state.service, user["username"].as_str().unwrap_or(""), 200)
        .await
        .unwrap_or_default();
    match render(
        &state,
        "patient_list.html",
        context! { title => "Available patients", patients => patients, user => user, endpoint => "available", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "available",
        ),
    }
}

#[derive(Deserialize)]
struct LastNameQuery {
    last_name: Option<String>,
}

async fn requested(
    State(state): State<Arc<PortalState>>,
    headers: HeaderMap,
    Query(query): Query<LastNameQuery>,
) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let last: String = query
        .last_name
        .unwrap_or_default()
        .chars()
        .take(50)
        .collect();
    let patients = proc::filteredlist(
        &state.service,
        user["username"].as_str().unwrap_or(""),
        &last,
    )
    .await
    .unwrap_or_default();
    match render(
        &state,
        "patient_list.html",
        context! { title => "My requested patients", filter_value => last, show_filter => true, patients => patients, user => user, endpoint => "requested", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "requested",
        ),
    }
}

#[derive(Deserialize)]
struct DateQuery {
    date: Option<String>,
}

async fn appointments(
    State(state): State<Arc<PortalState>>,
    headers: HeaderMap,
    Query(query): Query<DateQuery>,
) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let day = query.date.filter(|d| !d.is_empty());
    let appointments = proc::appointmentlist(
        &state.service,
        user["username"].as_str().unwrap_or(""),
        day.as_deref(),
    )
    .await
    .unwrap_or_default();
    match render(
        &state,
        "appointments.html",
        context! { day => day, appointments => appointments, user => user, endpoint => "appointments", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "appointments",
        ),
    }
}

async fn patient(
    State(state): State<Arc<PortalState>>,
    headers: HeaderMap,
    Path((patient_id, tab)): Path<(i64, String)>,
) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let username = user["username"].as_str().unwrap_or("").to_string();
    let tabs = {
        let mut t = vec!["demographics".to_string()];
        t.extend(proc::TABS.iter().map(|(name, _)| name.to_string()));
        t
    };
    if tab == "demographics" {
        match proc::getdemographics(&state.service, &username, patient_id).await {
            Ok(demo) => match render(
                &state,
                "patient.html",
                context! { tab => tab, tabs => tabs, patient => demo.clone(), demographics => demo, records => Vec::<Value>::new(), user => user, endpoint => "patient", csrf_token => sess.csrf.clone() },
            ) {
                Ok(html) => page(&state, &sess, html),
                Err(err) => html_error(
                    &state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &err.to_string(),
                    Some(&user),
                    "patient",
                ),
            },
            Err(ClinquiryError::NotFound(_)) => html_error(
                &state,
                StatusCode::NOT_FOUND,
                "Not found.",
                Some(&user),
                "patient",
            ),
            Err(err) => html_error(
                &state,
                StatusCode::BAD_REQUEST,
                &err.to_string(),
                Some(&user),
                "patient",
            ),
        }
    } else if proc::tab_types(&tab).is_none() {
        html_error(
            &state,
            StatusCode::NOT_FOUND,
            "Not found.",
            Some(&user),
            "patient",
        )
    } else {
        match proc::get_patient_info(&state.service, &username, patient_id, &tab).await {
            Ok(info) => match render(
                &state,
                "patient.html",
                context! { tab => tab, tabs => tabs, patient => info["patient"].clone(), demographics => Value::Null, records => info["records"].clone(), user => user, endpoint => "patient", csrf_token => sess.csrf.clone() },
            ) {
                Ok(html) => page(&state, &sess, html),
                Err(err) => html_error(
                    &state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &err.to_string(),
                    Some(&user),
                    "patient",
                ),
            },
            Err(ClinquiryError::NotFound(_)) => html_error(
                &state,
                StatusCode::NOT_FOUND,
                "Not found.",
                Some(&user),
                "patient",
            ),
            Err(_) => html_error(
                &state,
                StatusCode::NOT_FOUND,
                "Not found.",
                Some(&user),
                "patient",
            ),
        }
    }
}

#[derive(Deserialize)]
struct QueryForm {
    first_name: Option<String>,
    last_name: Option<String>,
}

async fn query(
    State(state): State<Arc<PortalState>>,
    headers: HeaderMap,
    Query(query): Query<QueryForm>,
) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let first: String = query
        .first_name
        .unwrap_or_default()
        .chars()
        .take(50)
        .collect();
    let last: String = query
        .last_name
        .unwrap_or_default()
        .chars()
        .take(50)
        .collect();
    let results = if first.is_empty() && last.is_empty() {
        None
    } else {
        state
            .service
            .search_patients(
                user["username"].as_str().unwrap_or(""),
                "",
                &first,
                &last,
                &json!(100),
            )
            .await
            .ok()
    };
    match render(
        &state,
        "query.html",
        context! { first => first, last => last, results => results, user => user, endpoint => "query", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "query",
        ),
    }
}

async fn me(State(state): State<Arc<PortalState>>, headers: HeaderMap) -> Response {
    let (sess, user) = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let me = proc::get_user_name(&state.service, user["username"].as_str().unwrap_or(""))
        .await
        .unwrap_or(json!({}));
    match render(
        &state,
        "me.html",
        context! { me => me, user => user, endpoint => "me", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "me",
        ),
    }
}

async fn help(State(state): State<Arc<PortalState>>, headers: HeaderMap) -> Response {
    let (sess, user) = load(&state, &headers).await;
    match render(
        &state,
        "help.html",
        context! { user => user.unwrap_or(Value::Null), endpoint => "help", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "help",
        ),
    }
}

async fn login_help(State(state): State<Arc<PortalState>>, headers: HeaderMap) -> Response {
    let (sess, user) = load(&state, &headers).await;
    match render(
        &state,
        "loginhelp.html",
        context! { user => user.unwrap_or(Value::Null), endpoint => "login_help", csrf_token => sess.csrf.clone() },
    ) {
        Ok(html) => page(&state, &sess, html),
        Err(err) => html_error(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
            None,
            "login_help",
        ),
    }
}

pub fn workflow_state(path: &str) -> Value {
    let (page, step, shows) = match path {
        "/login" => ("login", "sign-in", "User name and password form"),
        "/welcome" => (
            "welcome",
            "post-login confirmation",
            "Signed-in confirmation",
        ),
        "/" => (
            "home",
            "daily worklist",
            "Today's appointments and available patients",
        ),
        "/patients/available" => (
            "available",
            "open a viewable patient",
            "Every patient the caller may open",
        ),
        "/patients/requested" => (
            "my-list",
            "personal working list",
            "Personal list filtered by last-name prefix",
        ),
        "/appointments" => ("appointments", "schedule", "The provider's appointments"),
        "/query" => (
            "find-patient",
            "inquiry",
            "Search viewable patients by name",
        ),
        p if p.starts_with("/patient/") => (
            "patient",
            "record review",
            "Demographics or a record-category tab",
        ),
        "/me" => ("me", "identity", "Signed-in provider identity"),
        "/help" | "/help/login" => ("help", "guidance", "How to use the portal"),
        _ => ("unknown", "unknown", "Unrecognised portal path"),
    };
    json!({"path": path, "page": page, "workflow_step": step, "shows": shows})
}

#[allow(dead_code)]
fn _hashmap_marker() -> HashMap<String, String> {
    HashMap::new()
}
