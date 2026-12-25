// Copyright 2026 Roy Woods
use axum::body::Body;
use axum::http::{Request, StatusCode};
use clinquiry::api::{router, ApiState};
use clinquiry::passwords::{hash_password, verify_password};
use clinquiry::portal::{portal_router, PortalState};
use clinquiry::procedures as proc;
use clinquiry::Clinquiry;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

async fn setup() -> (tempfile::TempDir, Clinquiry, String, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("clinquiry.sqlite3");
    let service = Clinquiry::open(&db).await.unwrap();
    service
        .create_user("admin1", "Admin One", "admin", None, "cli")
        .await
        .unwrap();
    service
        .create_user("prov1", "Provider One", "provider", None, "cli")
        .await
        .unwrap();
    service
        .create_user("prov2", "Provider Two", "provider", None, "cli")
        .await
        .unwrap();
    let admin = service.store.create_token("admin1", "admin").await.unwrap();
    let write = service.store.create_token("prov1", "write").await.unwrap();
    let read = service.store.create_token("prov2", "read").await.unwrap();
    (dir, service, admin, write, read)
}

async fn call(
    app: axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let req = if let Some(body) = body {
        builder
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (status, value, headers)
}

#[tokio::test]
async fn health_public_and_auth_required() {
    let (_dir, service, _admin, _write, _read) = setup().await;
    let app = router(Arc::new(ApiState {
        service,
        tls_enabled: false,
    }));
    let (status, body, _) = call(app.clone(), "GET", "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    let (status, _, _) = call(app.clone(), "GET", "/patients", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(app, "GET", "/patients", Some("not-a-token"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn security_headers_and_roles_and_idor() {
    let (_dir, service, admin, write, read) = setup().await;
    let p1 = service
        .create_patient(
            &json!({"mrn": "T-1", "first_name": "Avery", "last_name": "Example"}),
            "admin1",
        )
        .await
        .unwrap();
    let p2 = service
        .create_patient(
            &json!({"mrn": "T-2", "first_name": "Blake", "last_name": "Sample"}),
            "admin1",
        )
        .await
        .unwrap();
    let uid = service.user_by_username("prov1").await.unwrap().unwrap()["user_id"]
        .as_i64()
        .unwrap();
    service
        .set_viewable(uid, p1["patient_id"].as_i64().unwrap(), true, "admin1")
        .await
        .unwrap();
    let app = router(Arc::new(ApiState {
        service: service.clone(),
        tls_enabled: false,
    }));
    let (_, _, headers) = call(app.clone(), "GET", "/health", None, None).await;
    assert_eq!(headers.get("X-Content-Type-Options").unwrap(), "nosniff");
    assert_eq!(headers.get("Cache-Control").unwrap(), "no-store");
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/users",
        Some(&write),
        Some(json!({"username": "x1"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/patients",
        Some(&read),
        Some(json!({"mrn": "Z", "first_name": "A", "last_name": "B"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = call(
        app.clone(),
        "GET",
        &format!("/patients/{}", p1["patient_id"]),
        Some(&write),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(
        app.clone(),
        "GET",
        &format!("/patients/{}", p2["patient_id"]),
        Some(&write),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(
        app.clone(),
        "GET",
        "/patients?limit=abc",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(app.clone(), "DELETE", "/patients", Some(&admin), None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let body = json!({"mrn": "DUP", "first_name": "A", "last_name": "B"});
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/patients",
        Some(&admin),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, payload, _) =
        call(app.clone(), "POST", "/patients", Some(&admin), Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!payload["error"].as_str().unwrap_or("").contains("UNIQUE"));
    let (status, _, _) = call(app.clone(), "GET", "/audit", Some(&write), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = call(app, "GET", "/audit", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn viewable_false_string_revokes_and_records_roundtrip() {
    let (_dir, service, admin, write, _read) = setup().await;
    let p1 = service
        .create_patient(
            &json!({"mrn": "T-1", "first_name": "Avery", "last_name": "Example"}),
            "admin1",
        )
        .await
        .unwrap();
    let p2 = service
        .create_patient(
            &json!({"mrn": "T-2", "first_name": "Blake", "last_name": "Sample"}),
            "admin1",
        )
        .await
        .unwrap();
    let uid = service.user_by_username("prov2").await.unwrap().unwrap()["user_id"]
        .as_i64()
        .unwrap();
    let app = router(Arc::new(ApiState {
        service: service.clone(),
        tls_enabled: false,
    }));
    let path = format!("/users/{uid}/patients/{}/viewable", p2["patient_id"]);
    let (status, _, _) = call(
        app.clone(),
        "POST",
        &path,
        Some(&admin),
        Some(json!({"viewable": "false"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(service
        .search_patients("prov2", "", "", "", &json!(50))
        .await
        .unwrap()
        .is_empty());
    let (status, _, _) = call(
        app.clone(),
        "POST",
        &path,
        Some(&admin),
        Some(json!({"viewable": "maybe"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    service
        .set_viewable(
            service.user_by_username("prov1").await.unwrap().unwrap()["user_id"]
                .as_i64()
                .unwrap(),
            p1["patient_id"].as_i64().unwrap(),
            true,
            "admin1",
        )
        .await
        .unwrap();
    let rec = json!({"record_type": "lab", "occurred_at": "2026-02-01T09:20:00Z", "title": "Synthetic panel", "payload": {"result": "synthetic"}});
    let (status, _, _) = call(
        app.clone(),
        "POST",
        &format!("/patients/{}/records", p1["patient_id"]),
        Some(&write),
        Some(rec),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, rows, _) = call(
        app.clone(),
        "GET",
        &format!("/patients/{}/records?type=lab", p1["patient_id"]),
        Some(&write),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rows[0]["payload"]["result"], "synthetic");
    let (status, hits, _) = call(app, "GET", "/search/records?q=panel", Some(&write), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hits[0]["title"], "Synthetic panel");
}

#[tokio::test]
async fn scrypt_matches_python_vector_and_rejects_truncation() {
    let encoded =
        "scrypt$16384$8$1$AAECAwQFBgcICQoLDA0ODw==$XoAkckypRdvpQKRRfAee3L6RGGsH2bh4lASTCfOrHuQ=";
    assert!(verify_password("correct-horse-battery", Some(encoded)));
    assert!(!verify_password("correct-horse-batterx", Some(encoded)));
    let hashed = hash_password("twelve-chars!").unwrap();
    assert!(hashed.starts_with("scrypt$16384$8$1$"));
    assert!(verify_password("twelve-chars!", Some(&hashed)));
    assert!(!verify_password("twelve-chars", Some(&hashed)));
}

async fn portal_login(app: axum::Router, password: &str) -> (axum::Router, String) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = response
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let csrf = html
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header("Cookie", &cookie)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "username=prov1&password={password}&csrf_token={csrf}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let cookie = response
        .headers()
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
        .unwrap_or(cookie);
    (app, cookie)
}

#[tokio::test]
async fn portal_login_flow_idor_csrf_and_procedures() {
    let (_dir, service, _admin, _write, _read) = setup().await;
    let password = "portal-password-1";
    service
        .set_password("prov1", password, "cli")
        .await
        .unwrap();
    let p1 = service
        .create_patient(
            &json!({"mrn": "T-1", "first_name": "Avery", "last_name": "Example"}),
            "admin1",
        )
        .await
        .unwrap();
    let p2 = service
        .create_patient(
            &json!({"mrn": "T-2", "first_name": "Blake", "last_name": "Sample"}),
            "admin1",
        )
        .await
        .unwrap();
    let uid = service.user_by_username("prov1").await.unwrap().unwrap()["user_id"]
        .as_i64()
        .unwrap();
    service
        .set_viewable(uid, p1["patient_id"].as_i64().unwrap(), true, "admin1")
        .await
        .unwrap();
    service
        .add_record(
            p1["patient_id"].as_i64().unwrap(),
            &json!({"record_type": "lab", "title": "Synthetic CBC", "payload": {"x": "1"}}),
            "admin1",
        )
        .await
        .unwrap();
    let state = Arc::new(PortalState::new(service.clone(), "s".repeat(48), false).unwrap());
    let app = portal_router(state);
    let response = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("username=prov1&password={password}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (app, cookie) = portal_login(app, password).await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Example, Avery"));
    assert!(!html.contains("Sample, Blake"));
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/patient/{}/demographics", p1["patient_id"]))
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/patient/{}/demographics", p2["patient_id"]))
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/patient/{}/laboratory", p1["patient_id"]))
                .header("Cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Synthetic CBC"));
    let names = proc::get_user_name(&service, "prov1").await.unwrap();
    assert_eq!(names["username"], "prov1");
    let available = proc::avaiblelist(&service, "prov1", 200).await.unwrap();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0]["mrn"], "T-1");
    let demo = proc::getdemographics(&service, "prov1", p1["patient_id"].as_i64().unwrap())
        .await
        .unwrap();
    assert_eq!(demo["last_name"], "Example");
    let info = proc::get_patient_info(
        &service,
        "prov1",
        p1["patient_id"].as_i64().unwrap(),
        "laboratory",
    )
    .await
    .unwrap();
    assert_eq!(info["patient"]["first_name"], "Avery");
    assert_eq!(info["records"][0]["title"], "Synthetic CBC");
}

#[tokio::test]
async fn portal_lockout_and_short_secret() {
    let (_dir, service, _a, _w, _r) = setup().await;
    let password = "portal-password-1";
    service
        .set_password("prov1", password, "cli")
        .await
        .unwrap();
    for _ in 0..proc::MAX_FAILED_LOGINS {
        assert!(proc::ver_log(&service, "prov1", "wrong-password-123")
            .await
            .unwrap()
            .is_none());
    }
    assert!(proc::ver_log(&service, "prov1", password)
        .await
        .unwrap()
        .is_none());
    assert!(PortalState::new(service, "short".into(), true).is_err());
}

#[tokio::test]
async fn parse_and_service_error_paths() {
    use clinquiry::parse::{parse_bool, parse_int, parse_text, scrub};
    assert!(parse_bool(&json!(true), "v").unwrap());
    assert!(!parse_bool(&json!("false"), "v").unwrap());
    assert!(parse_bool(&json!("maybe"), "v").is_err());
    assert_eq!(parse_int(&json!("5"), "x", Some(1), Some(10)).unwrap(), 5);
    assert!(parse_int(&json!("0"), "x", Some(1), Some(10)).is_err());
    assert_eq!(
        parse_text(Some(&json!("  ok ")), "f", 10, false).unwrap(),
        "ok"
    );
    assert!(parse_text(Some(&json!("a\u{0000}b")), "f", 10, false).is_err());
    assert_eq!(
        scrub(Some(
            &json!({"ssn": "x", "a": 1, "nested": {"password": "p", "b": 2}})
        )),
        json!({"a": 1, "nested": {"b": 2}})
    );
    let (_dir, service, _a, _w, _r) = setup().await;
    assert!(service
        .create_patient(
            &json!({"mrn": "X", "first_name": "A", "last_name": "B"}),
            "prov1"
        )
        .await
        .is_err());
    let p1 = service
        .create_patient(
            &json!({"mrn": "T-1", "first_name": "Avery", "last_name": "Example"}),
            "admin1",
        )
        .await
        .unwrap();
    assert!(service
        .add_image(
            p1["patient_id"].as_i64().unwrap(),
            &json!("http://example.test/x.png"),
            &json!(""),
            "admin1"
        )
        .await
        .is_err());
    assert!(service
        .add_appointment(
            &json!({"patient_id": p1["patient_id"], "starts_at": "nope"}),
            "admin1"
        )
        .await
        .is_err());
}

#[cfg(feature = "ai")]
#[tokio::test]
async fn ai_kill_switch_and_read_tools() {
    use clinquiry::ai::ai_enabled;
    use std::collections::HashMap;
    assert!(!ai_enabled(&HashMap::new()));
    let mut on = HashMap::new();
    on.insert("REPO_AI_ENABLED".into(), "1".into());
    assert!(ai_enabled(&on));
    on.insert("REPO_AI_DISABLED".into(), "1".into());
    assert!(!ai_enabled(&on));
}
