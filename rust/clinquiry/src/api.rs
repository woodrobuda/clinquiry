// Copyright 2026 Roy Woods
use crate::demo::seed_demo;
use crate::error::ClinquiryError;
use crate::parse::{parse_bool, parse_int, parse_text};
use crate::service::Clinquiry;
use crate::store::Principal;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use http_body_util::BodyExt;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

pub const MAX_BODY_BYTES: usize = 1_048_576;

#[derive(Clone)]
pub struct ApiState {
    pub service: Clinquiry,
    pub tls_enabled: bool,
}

struct Route {
    method: Method,
    pattern: Regex,
    role: &'static str,
}

fn routes() -> Vec<Route> {
    let id = r"(?P<patient_id>[0-9]{1,12})";
    let uid = r"(?P<user_id>[0-9]{1,12})";
    vec![
        Route {
            method: Method::GET,
            pattern: Regex::new(r"^/patients$").unwrap(),
            role: "read",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(r"^/patients$").unwrap(),
            role: "write",
        },
        Route {
            method: Method::GET,
            pattern: Regex::new(&format!(r"^/patients/{id}$")).unwrap(),
            role: "read",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(&format!(r"^/patients/{id}/safety$")).unwrap(),
            role: "write",
        },
        Route {
            method: Method::GET,
            pattern: Regex::new(&format!(r"^/patients/{id}/records$")).unwrap(),
            role: "read",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(&format!(r"^/patients/{id}/records$")).unwrap(),
            role: "write",
        },
        Route {
            method: Method::GET,
            pattern: Regex::new(&format!(r"^/patients/{id}/images$")).unwrap(),
            role: "read",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(&format!(r"^/patients/{id}/images$")).unwrap(),
            role: "write",
        },
        Route {
            method: Method::GET,
            pattern: Regex::new(r"^/search/records$").unwrap(),
            role: "read",
        },
        Route {
            method: Method::GET,
            pattern: Regex::new(r"^/appointments$").unwrap(),
            role: "read",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(r"^/appointments$").unwrap(),
            role: "write",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(r"^/users$").unwrap(),
            role: "admin",
        },
        Route {
            method: Method::GET,
            pattern: Regex::new(&format!(r"^/users/{uid}/patients$")).unwrap(),
            role: "read",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(&format!(r"^/users/{uid}/patients$")).unwrap(),
            role: "write",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(&format!(r"^/users/{uid}/patients/{id}/viewable$")).unwrap(),
            role: "admin",
        },
        Route {
            method: Method::POST,
            pattern: Regex::new(r"^/demo/seed$").unwrap(),
            role: "admin",
        },
        Route {
            method: Method::GET,
            pattern: Regex::new(r"^/audit$").unwrap(),
            role: "admin",
        },
    ]
}

fn json_response(status: StatusCode, body: Value, tls: bool, extra: &[(&str, &str)]) -> Response {
    let raw = if status == StatusCode::NO_CONTENT {
        Vec::new()
    } else {
        serde_json::to_vec(&body)
            .unwrap_or_else(|_| b"{\"error\":\"internal server error\"}".to_vec())
    };
    let mut response = Response::new(raw.into());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    headers.insert(
        "Content-Security-Policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    if tls {
        headers.insert(
            "Strict-Transport-Security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    for (k, v) in extra {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, value);
        }
    }
    response
}

fn error_response(err: ClinquiryError, tls: bool) -> Response {
    match err {
        ClinquiryError::PayloadTooLarge => json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error": "request body too large"}),
            tls,
            &[],
        ),
        ClinquiryError::Forbidden(msg) => json_response(
            StatusCode::FORBIDDEN,
            json!({"error": if msg.is_empty() { "forbidden".into() } else { msg }}),
            tls,
            &[],
        ),
        ClinquiryError::NotFound(msg) => json_response(
            StatusCode::NOT_FOUND,
            json!({"error": if msg.is_empty() { "not found".into() } else { msg }}),
            tls,
            &[],
        ),
        ClinquiryError::Conflict => json_response(
            StatusCode::CONFLICT,
            json!({"error": "conflict with existing data"}),
            tls,
            &[],
        ),
        ClinquiryError::BadRequest(msg) | ClinquiryError::Value(msg) => {
            json_response(StatusCode::BAD_REQUEST, json!({"error": msg}), tls, &[])
        }
        ClinquiryError::Sqlx(sqlx::Error::Database(_)) => json_response(
            StatusCode::CONFLICT,
            json!({"error": "conflict with existing data"}),
            tls,
            &[],
        ),
        _ => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "internal server error"}),
            tls,
            &[],
        ),
    }
}

fn parse_query(uri: &Uri) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(query) = uri.query() {
        for pair in query.split('&').take(50) {
            if pair.is_empty() {
                continue;
            }
            let mut parts = pair.splitn(2, '=');
            let key = urlencoding::decode(parts.next().unwrap_or(""))
                .unwrap_or_default()
                .into_owned();
            let value = urlencoding::decode(parts.next().unwrap_or(""))
                .unwrap_or_default()
                .into_owned();
            map.insert(key, value);
        }
    }
    map
}

fn read_json(headers: &HeaderMap, body: &Bytes) -> Result<Value, ClinquiryError> {
    if let Some(len) = headers.get(header::CONTENT_LENGTH) {
        let length: i64 = len
            .to_str()
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| ClinquiryError::bad("invalid Content-Length"))?;
        if length < 0 {
            return Err(ClinquiryError::bad("invalid Content-Length"));
        }
        if length as usize > MAX_BODY_BYTES {
            return Err(ClinquiryError::PayloadTooLarge);
        }
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(ClinquiryError::PayloadTooLarge);
    }
    if body.is_empty() {
        return Ok(json!({}));
    }
    let data: Value =
        serde_json::from_slice(body).map_err(|_| ClinquiryError::bad("body must be valid JSON"))?;
    if !data.is_object() {
        return Err(ClinquiryError::bad("body must be a JSON object"));
    }
    Ok(data)
}

async fn principal(state: &ApiState, headers: &HeaderMap) -> Option<Principal> {
    let header = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = header.strip_prefix("Bearer ")?.trim();
    state.service.store.authenticate(token).await.ok().flatten()
}

async fn dispatch(State(state): State<Arc<ApiState>>, request: Request) -> Response {
    let method = request.method().clone();
    let uri = request.uri().clone();
    let headers = request.headers().clone();
    let body = match request.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid request"}),
                state.tls_enabled,
                &[],
            )
        }
    };
    let tls = state.tls_enabled;
    if method != Method::GET && method != Method::POST {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error": "method not allowed"}),
            tls,
            &[],
        );
    }
    let path = uri.path();
    if method == Method::GET && path == "/health" {
        return json_response(StatusCode::OK, json!({"status": "ok"}), tls, &[]);
    }
    let table = routes();
    let candidates: Vec<&Route> = table.iter().filter(|r| r.pattern.is_match(path)).collect();
    if candidates.is_empty() {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({"error": "route not found"}),
            tls,
            &[],
        );
    }
    let Some(matched) = candidates.iter().find(|r| r.method == method) else {
        let mut allow: Vec<&str> = candidates.iter().map(|r| r.method.as_str()).collect();
        allow.sort();
        allow.dedup();
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error": "method not allowed"}),
            tls,
            &[("Allow", &allow.join(", "))],
        );
    };
    let Some(principal) = principal(&state, &headers).await else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
            tls,
            &[("WWW-Authenticate", "Bearer")],
        );
    };
    if let Err(err) = principal.require(matched.role) {
        return error_response(err, tls);
    }
    let caps = matched.pattern.captures(path);
    let mut params = HashMap::new();
    if let Some(caps) = caps.as_ref() {
        for name in ["patient_id", "user_id"] {
            if let Some(m) = caps.name(name) {
                params.insert(name.to_string(), m.as_str().to_string());
            }
        }
    }
    let query = parse_query(&uri);
    let body = if method == Method::POST {
        match read_json(&headers, &body) {
            Ok(v) => v,
            Err(err) => return error_response(err, tls),
        }
    } else {
        json!({})
    };
    match handle(
        &state.service,
        &principal,
        path,
        &method,
        &params,
        &query,
        &body,
    )
    .await
    {
        Ok((status, value)) => json_response(
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            value,
            tls,
            &[],
        ),
        Err(err) => error_response(err, tls),
    }
}

async fn handle(
    s: &Clinquiry,
    p: &Principal,
    path: &str,
    method: &Method,
    params: &HashMap<String, String>,
    query: &HashMap<String, String>,
    body: &Value,
) -> Result<(u16, Value), ClinquiryError> {
    let q = |k: &str| query.get(k).cloned().unwrap_or_default();
    if path == "/patients" && method == Method::GET {
        return Ok((
            200,
            json!(
                s.search_patients(
                    &p.actor,
                    &q("mrn"),
                    &q("first_name"),
                    &q("last_name"),
                    &json!(if q("limit").is_empty() {
                        "50".into()
                    } else {
                        q("limit")
                    }),
                )
                .await?
            ),
        ));
    }
    if path == "/patients" && method == Method::POST {
        return Ok((201, s.create_patient(body, &p.actor).await?));
    }
    if path.starts_with("/patients/") && path.ends_with("/safety") {
        let pid = parse_int(
            &json!(params.get("patient_id").cloned().unwrap_or_default()),
            "patient_id",
            Some(1),
            None,
        )?;
        return Ok((
            200,
            s.update_safety(
                pid,
                &p.actor,
                body.get("caution_bits"),
                body.get("adverse_reactions"),
            )
            .await?,
        ));
    }
    if path.starts_with("/patients/") && path.ends_with("/records") && method == Method::GET {
        let pid = parse_int(
            &json!(params.get("patient_id").cloned().unwrap_or_default()),
            "patient_id",
            Some(1),
            None,
        )?;
        let kind = q("type");
        return Ok((
            200,
            json!(
                s.list_records(
                    pid,
                    &p.actor,
                    if kind.is_empty() {
                        None
                    } else {
                        Some(kind.as_str())
                    },
                    &json!(if q("limit").is_empty() {
                        "500".into()
                    } else {
                        q("limit")
                    }),
                )
                .await?
            ),
        ));
    }
    if path.starts_with("/patients/") && path.ends_with("/records") && method == Method::POST {
        let pid = parse_int(
            &json!(params.get("patient_id").cloned().unwrap_or_default()),
            "patient_id",
            Some(1),
            None,
        )?;
        return Ok((201, s.add_record(pid, body, &p.actor).await?));
    }
    if path.starts_with("/patients/") && path.ends_with("/images") && method == Method::GET {
        let pid = parse_int(
            &json!(params.get("patient_id").cloned().unwrap_or_default()),
            "patient_id",
            Some(1),
            None,
        )?;
        return Ok((200, json!(s.list_images(pid, &p.actor).await?)));
    }
    if path.starts_with("/patients/") && path.ends_with("/images") && method == Method::POST {
        let pid = parse_int(
            &json!(params.get("patient_id").cloned().unwrap_or_default()),
            "patient_id",
            Some(1),
            None,
        )?;
        return Ok((
            201,
            s.add_image(
                pid,
                body.get("image_url").unwrap_or(&Value::Null),
                body.get("caption").unwrap_or(&json!("")),
                &p.actor,
            )
            .await?,
        ));
    }
    if path.starts_with("/patients/") && method == Method::GET {
        let pid = parse_int(
            &json!(params.get("patient_id").cloned().unwrap_or_default()),
            "patient_id",
            Some(1),
            None,
        )?;
        return Ok((200, s.patient_profile(pid, &p.actor).await?));
    }
    if path == "/search/records" {
        let kind = q("type");
        return Ok((
            200,
            json!(
                s.search_records(
                    &q("q"),
                    &p.actor,
                    if kind.is_empty() {
                        None
                    } else {
                        Some(kind.as_str())
                    },
                    &json!(if q("limit").is_empty() {
                        "100".into()
                    } else {
                        q("limit")
                    }),
                )
                .await?
            ),
        ));
    }
    if path == "/appointments" && method == Method::GET {
        let patient = if q("patient_id").is_empty() {
            None
        } else {
            Some(parse_int(
                &json!(q("patient_id")),
                "patient_id",
                Some(1),
                None,
            )?)
        };
        let date = q("date");
        return Ok((
            200,
            json!(
                s.list_appointments(
                    &p.actor,
                    patient,
                    if date.is_empty() {
                        None
                    } else {
                        Some(date.as_str())
                    },
                    &json!(if q("limit").is_empty() {
                        "500".into()
                    } else {
                        q("limit")
                    }),
                )
                .await?
            ),
        ));
    }
    if path == "/appointments" && method == Method::POST {
        return Ok((201, s.add_appointment(body, &p.actor).await?));
    }
    if path == "/users" {
        return Ok((
            201,
            s.create_user(
                body.get("username").and_then(|v| v.as_str()).unwrap_or(""),
                body.get("display_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                body.get("role")
                    .and_then(|v| v.as_str())
                    .unwrap_or("provider"),
                None,
                &p.actor,
            )
            .await?,
        ));
    }
    if path.contains("/patients/") && path.ends_with("/viewable") {
        let uid = parse_int(
            &json!(params.get("user_id").cloned().unwrap_or_default()),
            "user_id",
            Some(1),
            None,
        )?;
        let pid = parse_int(
            &json!(params.get("patient_id").cloned().unwrap_or_default()),
            "patient_id",
            Some(1),
            None,
        )?;
        let viewable = parse_bool(body.get("viewable").unwrap_or(&json!(true)), "viewable")?;
        return Ok((
            200,
            json!(s.set_viewable(uid, pid, viewable, &p.actor).await?),
        ));
    }
    if path.starts_with("/users/") && path.ends_with("/patients") && method == Method::GET {
        let uid = parse_int(
            &json!(params.get("user_id").cloned().unwrap_or_default()),
            "user_id",
            Some(1),
            None,
        )?;
        let viewable = parse_bool(
            &json!(if q("viewable").is_empty() {
                "false".into()
            } else {
                q("viewable")
            }),
            "viewable",
        )?;
        return Ok((
            200,
            json!(s.list_user_patients(uid, viewable, &p.actor).await?),
        ));
    }
    if path.starts_with("/users/") && path.ends_with("/patients") && method == Method::POST {
        let uid = parse_int(
            &json!(params.get("user_id").cloned().unwrap_or_default()),
            "user_id",
            Some(1),
            None,
        )?;
        let action = parse_text(
            Some(&json!(body
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("add"))),
            "action",
            10,
            false,
        )?;
        if action != "add" && action != "remove" {
            return Ok((400, json!({"error": "action must be add or remove"})));
        }
        let pid = parse_int(
            body.get("patient_id").unwrap_or(&Value::Null),
            "patient_id",
            Some(1),
            None,
        )?;
        return Ok((
            200,
            json!(
                s.update_patient_list(uid, pid, action == "add", &p.actor)
                    .await?
            ),
        ));
    }
    if path == "/demo/seed" {
        return Ok((200, seed_demo(s, &p.actor, "demo-provider", 12).await?));
    }
    if path == "/audit" {
        s.require_admin_actor(&p.actor).await?;
        let entity_type = q("entity_type");
        let entity_id = q("entity_id");
        return Ok((
            200,
            json!(
                s.store
                    .audit_events(
                        if entity_type.is_empty() {
                            None
                        } else {
                            Some(entity_type.as_str())
                        },
                        if entity_id.is_empty() {
                            None
                        } else {
                            Some(entity_id.as_str())
                        },
                        &json!(if q("limit").is_empty() {
                            "100".into()
                        } else {
                            q("limit")
                        }),
                    )
                    .await?
            ),
        ));
    }
    Err(ClinquiryError::not_found("route not found"))
}

pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .fallback(dispatch)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES + 1))
        .with_state(state)
}

pub fn loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

pub fn refuse_public_bind(host: &str, tls: bool, behind_proxy: bool) -> Result<(), ClinquiryError> {
    if !loopback(host) && !tls && !behind_proxy {
        Err(ClinquiryError::bad(
            "binding beyond loopback requires --tls-cert/--tls-key or --behind-tls-proxy",
        ))
    } else {
        Ok(())
    }
}

#[allow(dead_code)]
fn _into_response_marker(r: Response) -> impl IntoResponse {
    r
}
