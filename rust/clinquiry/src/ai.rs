// Copyright 2026 Roy Woods
//! Optional read-only advisory AI layer. Off unless compiled with `--features ai` and
//! `REPO_AI_ENABLED=1`. `REPO_AI_DISABLED=1` always wins. Nothing is written by AI.
use crate::error::{ClinquiryError, Result};
use crate::portal::workflow_state;
use crate::procedures as proc;
use crate::service::Clinquiry;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Subcommand;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;

const ENABLE: &str = "REPO_AI_ENABLED";
const DISABLE: &str = "REPO_AI_DISABLED";
const DISABLED_MESSAGE: &str = "AI access is disabled. Set REPO_AI_ENABLED=1 (and leave REPO_AI_DISABLED unset) to enable it; REPO_AI_DISABLED=1 always keeps it off. Nothing was started and no model was contacted.";

#[derive(Subcommand, Debug)]
pub enum AiCommands {
    Mcp {
        #[arg(long, default_value = "stdio")]
        transport: String,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8766)]
        port: u16,
    },
    Web {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8765)]
        port: u16,
    },
    Tools,
    HashToken {
        #[arg(long)]
        principal: String,
        #[arg(long, default_value = "viewer")]
        role: String,
    },
}

pub fn ai_enabled(env: &HashMap<String, String>) -> bool {
    let disable = env
        .get(DISABLE)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(disable.as_str(), "" | "0" | "false" | "no" | "off") {
        return false;
    }
    let enable = env
        .get(ENABLE)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(enable.as_str(), "1" | "true" | "yes" | "on")
}

fn env_map() -> HashMap<String, String> {
    std::env::vars().collect()
}

fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[derive(Clone)]
struct AiState {
    service: Clinquiry,
    principal: String,
    role: String,
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

async fn resolve_principal(
    service: &Clinquiry,
    headers: &HeaderMap,
    env: &HashMap<String, String>,
) -> Option<(String, String)> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = auth.strip_prefix("Bearer ")?.trim();
    if let Ok(Some(p)) = service.store.authenticate(token).await {
        let role = if p.role == "read" {
            "viewer"
        } else {
            "analyst"
        };
        return Some((p.actor, role.to_string()));
    }
    let listed = env.get("REPO_AI_TOKENS").cloned().unwrap_or_default();
    let digest = hash_token(token);
    for entry in listed.split(',') {
        let parts: Vec<_> = entry.split(':').collect();
        if parts.len() == 3 && parts[2] == digest {
            return Some((parts[0].to_string(), parts[1].to_string()));
        }
    }
    None
}

fn tools_for(role: &str) -> Vec<Value> {
    let mut tools = vec![
        json!({"name": "list_inquiries", "min_role": "analyst", "description": "List physician inquiries (viewable patients) the caller may see."}),
        json!({"name": "inquiry_results", "min_role": "analyst", "description": "Result list for one visible inquiry/patient: records by type, title and date."}),
        json!({"name": "portal_page_state", "min_role": "viewer", "description": "Where the caller is in the provider-portal flow and what the current page shows."}),
        json!({"name": "inquiry_result_summary", "min_role": "analyst", "description": "Plain-language summary of inquiry results. Advisory only."}),
        json!({"name": "portal_navigation_help", "min_role": "viewer", "description": "Explain the current portal page and the next safe navigation step."}),
        json!({"name": "draft_inquiry_summary", "min_role": "analyst", "description": "Draft an inquiry summary for physician review. Not sent anywhere."}),
        json!({"name": "directory_summary", "min_role": "viewer", "description": "Counts only; no identifiers."}),
        json!({"name": "propose_change", "min_role": "viewer", "description": "Return a proposal for a human to apply. Nothing is changed."}),
    ];
    if role == "viewer" {
        tools.retain(|t| t["min_role"] == "viewer");
    }
    tools
}

async fn call_tool(state: &AiState, name: &str, args: &Value) -> Result<Value> {
    match name {
        "directory_summary" => {
            let patients: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM patients")
                .fetch_one(&state.service.store.pool)
                .await?;
            Ok(json!({"patients": patients.0}))
        }
        "list_inquiries" => {
            if state.role == "viewer" {
                return Err(ClinquiryError::forbidden("role 'analyst' required"));
            }
            let rows = proc::avaiblelist(&state.service, &state.principal, 100).await?;
            Ok(json!(rows
                .into_iter()
                .map(|p| json!({
                    "patient_id": p["patient_id"],
                    "initials": format!("{}{}", p["first_name"].as_str().unwrap_or("?").chars().next().unwrap_or('?'), p["last_name"].as_str().unwrap_or("?").chars().next().unwrap_or('?')),
                    "mrn_hint": p["mrn"].as_str().map(|m| format!("…{}", &m[m.len().saturating_sub(2)..])).unwrap_or_else(|| "…".into()),
                }))
                .collect::<Vec<_>>()))
        }
        "inquiry_results" => {
            if state.role == "viewer" {
                return Err(ClinquiryError::forbidden("role 'analyst' required"));
            }
            let pid = args
                .get("patient_id")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| ClinquiryError::bad("patient_id required"))?;
            let records = state
                .service
                .list_records(pid, &state.principal, None, &json!(100))
                .await?;
            Ok(json!(records
                .into_iter()
                .map(|r| json!({
                    "record_id": r["record_id"],
                    "record_type": r["record_type"],
                    "occurred_at": r["occurred_at"],
                    "title": r["title"],
                    "payload_fields": r["payload"].as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()).unwrap_or_default(),
                }))
                .collect::<Vec<_>>()))
        }
        "portal_page_state" | "portal_navigation_help" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("/");
            let mut state_value = workflow_state(path);
            if name == "portal_navigation_help" {
                state_value["help"] = json!(format!(
                    "You are on the {} page. It shows {}. Use the top bar to move to Home, Available patients, My list, Appointments, Find patient or Help. This assistant cannot change records.",
                    state_value["page"].as_str().unwrap_or("current"),
                    state_value["shows"].as_str().unwrap_or("portal content")
                ));
            }
            Ok(state_value)
        }
        "inquiry_result_summary" | "draft_inquiry_summary" => {
            if state.role == "viewer" {
                return Err(ClinquiryError::forbidden("role 'analyst' required"));
            }
            let pid = args
                .get("patient_id")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| ClinquiryError::bad("patient_id required"))?;
            let profile = state.service.patient_profile(pid, &state.principal).await?;
            let records = state
                .service
                .list_records(pid, &state.principal, None, &json!(50))
                .await?;
            let titles: Vec<String> = records
                .iter()
                .map(|r| {
                    format!(
                        "{} ({})",
                        r["title"].as_str().unwrap_or("untitled"),
                        r["record_type"].as_str().unwrap_or("")
                    )
                })
                .collect();
            let summary = format!(
                "Synthetic inquiry summary for review only. Patient {} {} (MRN {}). {} record(s) are on file: {}. Caution flags: {}. This is not clinical advice and nothing was sent or changed.",
                profile["first_name"].as_str().unwrap_or(""),
                profile["last_name"].as_str().unwrap_or(""),
                profile["mrn"].as_str().unwrap_or(""),
                titles.len(),
                if titles.is_empty() { "none".into() } else { titles.join("; ") },
                profile["caution_bits"]
            );
            Ok(json!({
                "summary": summary,
                "draft": name == "draft_inquiry_summary",
                "requires_human_approval": true,
                "sent": false
            }))
        }
        "propose_change" => Ok(json!({
            "status": "proposed_not_applied",
            "requires_human_approval": true,
            "proposal": args,
            "how_to_apply": "A Clinquiry user applies the change through the JSON API or portal. Nothing was changed by the AI."
        })),
        _ => Err(ClinquiryError::not_found(format!("unknown tool {name}"))),
    }
}

async fn maybe_model(prompt: &str, env: &HashMap<String, String>) -> Option<String> {
    if !ai_enabled(env) {
        return None;
    }
    let base = env.get("REPO_AI_BASE_URL").cloned().unwrap_or_default();
    let model = env.get("REPO_AI_MODEL").cloned().unwrap_or_default();
    if base.is_empty() || model.is_empty() {
        return None;
    }
    let allow_remote = truthy(
        env.get("REPO_AI_ALLOW_REMOTE_BACKEND")
            .map(String::as_str)
            .unwrap_or(""),
    );
    let url = format!("{}/chat/completions", base.trim_end_matches('/'));
    if let Ok(parsed) = url::Url::parse(&base) {
        let host = parsed.host_str().unwrap_or("");
        let local = matches!(host, "127.0.0.1" | "localhost" | "::1");
        if !local && (parsed.scheme() != "https" || !allow_remote) {
            return None;
        }
    }
    let client = reqwest::Client::new();
    let key_var = env
        .get("REPO_AI_API_KEY_ENV")
        .cloned()
        .unwrap_or_else(|| "REPO_AI_API_KEY".into());
    let mut req = client.post(url).json(&json!({
        "model": model,
        "messages": [
            {"role": "system", "content": "You are a read-only Clinquiry assistant. Synthetic data only. Not for clinical use. Never claim to change records."},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": 400
    }));
    if let Some(key) = env.get(&key_var) {
        req = req.bearer_auth(key);
    }
    let response = req.send().await.ok()?;
    let body: Value = response.json().await.ok()?;
    body["choices"][0]["message"]["content"]
        .as_str()
        .map(|s| s.to_string())
}

pub async fn run_ai(command: &AiCommands, database: &str) -> Result<i32> {
    let env = env_map();
    if !ai_enabled(&env) {
        eprintln!("clinquiry-ai: {DISABLED_MESSAGE}");
        return Ok(3);
    }
    match command {
        AiCommands::HashToken { principal, role } => {
            let mut raw = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
            let token =
                base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw);
            println!("token (give to the user once; it is not stored): {token}");
            println!(
                "REPO_AI_TOKENS entry: {principal}:{role}:{}",
                hash_token(&token)
            );
            Ok(0)
        }
        AiCommands::Tools => {
            for tool in tools_for("analyst") {
                println!("{tool}");
            }
            Ok(0)
        }
        AiCommands::Web { host, port } => {
            if !crate::api::loopback(host) {
                return Err(ClinquiryError::bad(
                    "AI web chat binds loopback only unless a TLS proxy is used",
                ));
            }
            let service = Clinquiry::open(database).await?;
            let state = Arc::new(AiState {
                service,
                principal: env
                    .get("REPO_AI_MCP_PRINCIPAL")
                    .cloned()
                    .unwrap_or_else(|| "local".into()),
                role: "analyst".into(),
            });
            let app = web_router(state);
            let addr: std::net::SocketAddr = format!("{host}:{port}")
                .parse()
                .map_err(|_| ClinquiryError::bad("invalid bind address"))?;
            println!("Clinquiry AI chat listening on http://{host}:{port}");
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| ClinquiryError::Other(e.to_string()))?;
            axum::serve(listener, app)
                .await
                .map_err(|e| ClinquiryError::Other(e.to_string()))?;
            Ok(0)
        }
        AiCommands::Mcp {
            transport,
            host,
            port,
        } => {
            let service = Clinquiry::open(database).await?;
            if transport == "stdio" {
                run_stdio(service).await?;
                Ok(0)
            } else {
                if !crate::api::loopback(host) {
                    return Err(ClinquiryError::bad("AI MCP HTTP binds loopback only"));
                }
                let state = Arc::new(AiState {
                    service,
                    principal: env
                        .get("REPO_AI_MCP_PRINCIPAL")
                        .cloned()
                        .unwrap_or_else(|| "local".into()),
                    role: env
                        .get("REPO_AI_MCP_ROLE")
                        .cloned()
                        .unwrap_or_else(|| "viewer".into()),
                });
                let app = mcp_http_router(state);
                let addr: std::net::SocketAddr = format!("{host}:{port}")
                    .parse()
                    .map_err(|_| ClinquiryError::bad("invalid bind address"))?;
                println!("Clinquiry MCP listening on http://{host}:{port}/mcp");
                let listener = tokio::net::TcpListener::bind(addr)
                    .await
                    .map_err(|e| ClinquiryError::Other(e.to_string()))?;
                axum::serve(listener, app)
                    .await
                    .map_err(|e| ClinquiryError::Other(e.to_string()))?;
                Ok(0)
            }
        }
    }
}

async fn run_stdio(service: Clinquiry) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let env = env_map();
    let principal = env
        .get("REPO_AI_MCP_PRINCIPAL")
        .cloned()
        .unwrap_or_else(|| "local".into());
    let role = env
        .get("REPO_AI_MCP_ROLE")
        .cloned()
        .unwrap_or_else(|| "viewer".into());
    let state = AiState {
        service,
        principal,
        role,
    };
    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Ok(Some(line)) = stdin.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = serde_json::from_str(&line).unwrap_or(json!({}));
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let result = match method {
            "initialize" => {
                json!({"protocolVersion": "2024-11-05", "serverInfo": {"name": "clinquiry", "version": "0.2.0"}, "capabilities": {"tools": {}}})
            }
            "tools/list" => {
                json!({"tools": tools_for(&state.role).into_iter().map(|t| json!({"name": t["name"], "description": t["description"], "inputSchema": {"type": "object"}})).collect::<Vec<_>>() })
            }
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or("");
                let args = req["params"].get("arguments").cloned().unwrap_or(json!({}));
                match call_tool(&state, name, &args).await {
                    Ok(value) => {
                        json!({"content": [{"type": "text", "text": value.to_string()}], "isError": false})
                    }
                    Err(err) => {
                        json!({"content": [{"type": "text", "text": err.to_string()}], "isError": true})
                    }
                }
            }
            "notifications/initialized" => continue,
            _ => json!({"error": "method not found"}),
        };
        let reply = json!({"jsonrpc": "2.0", "id": id, "result": result});
        stdout.write_all(reply.to_string().as_bytes()).await.ok();
        stdout.write_all(b"\n").await.ok();
    }
    Ok(())
}

fn web_router(state: Arc<AiState>) -> Router {
    Router::new()
        .route("/", get(chat_page))
        .route("/chat.js", get(chat_js))
        .route("/api/tools", get(api_tools))
        .route("/api/chat", post(api_chat))
        .route("/api/call", post(api_call))
        .with_state(state)
}

fn mcp_http_router(state: Arc<AiState>) -> Router {
    Router::new()
        .route("/mcp", post(mcp_http))
        .with_state(state)
}

fn security(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert("Content-Security-Policy", HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"));
    headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn chat_page() -> Response {
    security(Html(CHAT_PAGE).into_response())
}

async fn chat_js() -> Response {
    security(
        (
            [(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )],
            CHAT_JS,
        )
            .into_response(),
    )
}

async fn api_tools(State(state): State<Arc<AiState>>, headers: HeaderMap) -> Response {
    let env = env_map();
    let Some((_, role)) = resolve_principal(&state.service, &headers, &env).await else {
        return security(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response(),
        );
    };
    security(Json(json!({"tools": tools_for(&role)})).into_response())
}

async fn api_call(
    State(state): State<Arc<AiState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let env = env_map();
    let Some((principal, role)) = resolve_principal(&state.service, &headers, &env).await else {
        return security(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response(),
        );
    };
    let local = AiState {
        service: state.service.clone(),
        principal,
        role,
    };
    let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let args = body.get("arguments").cloned().unwrap_or(json!({}));
    match call_tool(&local, name, &args).await {
        Ok(value) => security(Json(value).into_response()),
        Err(err) => security(
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": err.to_string()})),
            )
                .into_response(),
        ),
    }
}

async fn api_chat(
    State(state): State<Arc<AiState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let env = env_map();
    let Some((principal, role)) = resolve_principal(&state.service, &headers, &env).await else {
        return security(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
                .into_response(),
        );
    };
    let message = body.get("message").and_then(|v| v.as_str()).unwrap_or("");
    let local = AiState {
        service: state.service.clone(),
        principal,
        role,
    };
    let path = body.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    let nav = call_tool(&local, "portal_navigation_help", &json!({"path": path}))
        .await
        .unwrap_or(json!({}));
    let model = maybe_model(message, &env).await;
    security(Json(json!({
        "advisory": true,
        "read_only": true,
        "navigation": nav,
        "reply": model.unwrap_or_else(|| "AI model backend is off. Use the read-only tools; a person must approve any change.".into()),
        "sent": false
    })).into_response())
}

async fn mcp_http(
    State(state): State<Arc<AiState>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let env = env_map();
    let Some((principal, role)) = resolve_principal(&state.service, &headers, &env).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    };
    let local = AiState {
        service: state.service.clone(),
        principal,
        role,
    };
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let result = match method {
        "tools/list" => json!({"tools": tools_for(&local.role)}),
        "tools/call" => {
            let name = req["params"]["name"].as_str().unwrap_or("");
            let args = req["params"].get("arguments").cloned().unwrap_or(json!({}));
            match call_tool(&local, name, &args).await {
                Ok(value) => json!({"content": [{"type": "text", "text": value.to_string()}]}),
                Err(err) => json!({"isError": true, "error": err.to_string()}),
            }
        }
        _ => json!({"ok": true}),
    };
    Json(json!({"jsonrpc": "2.0", "id": req.get("id"), "result": result})).into_response()
}

const CHAT_PAGE: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Clinquiry AI assistant</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
</head>
<body>
<h1>Clinquiry AI assistant</h1>
<p>Read-only and advisory. Synthetic data, research use only, not for clinical use. Nothing is changed or sent from here; a person must approve any change.</p>
<p>Paste an API token, then ask about inquiries, result lists, or the portal page you are on.</p>
<label for="token">Access token</label>
<input id="token" type="password" autocomplete="off">
<label for="path">Current portal path</label>
<input id="path" value="/">
<label for="msg">Message</label>
<textarea id="msg" rows="3"></textarea>
<button id="send" type="button">Send</button>
<pre id="out"></pre>
<script src="/chat.js"></script>
</body></html>
"#;

const CHAT_JS: &str = r#"
document.getElementById('send').onclick = async () => {
  const token = document.getElementById('token').value.trim();
  const message = document.getElementById('msg').value;
  const path = document.getElementById('path').value;
  const res = await fetch('/api/chat', {method:'POST', headers:{'Authorization':'Bearer '+token,'Content-Type':'application/json'}, body: JSON.stringify({message, path})});
  document.getElementById('out').textContent = await res.text();
};
"#;
