// Copyright 2026 Roy Woods
use crate::error::{ClinquiryError, Result};
use crate::parse::{actor_ok, parse_int, scrub, utc_now};
use rand::RngCore;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{Column, Row, SqlitePool, TypeInfo};
use std::path::Path;
use std::str::FromStr;

pub const CORE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS api_tokens (
    token_id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('read','write','admin')),
    token_sha256 TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT,
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_entity ON audit_log(entity_type, entity_id);
"#;

pub const APP_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS patients (
    patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
    mrn TEXT NOT NULL UNIQUE, first_name TEXT NOT NULL, middle_name TEXT NOT NULL DEFAULT '',
    last_name TEXT NOT NULL, suffix TEXT NOT NULL DEFAULT '', birth_date TEXT,
    sex TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '',
    postal_code TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '',
    caution_bits INTEGER NOT NULL DEFAULT 0,
    adverse_reactions TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_patients_name ON patients(last_name, first_name);
CREATE TABLE IF NOT EXISTS app_users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'provider' CHECK(role IN ('provider','admin')),
    password_hash TEXT, active INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS patient_lists (
    user_id INTEGER NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    added_at TEXT NOT NULL, PRIMARY KEY(user_id, patient_id)
);
CREATE TABLE IF NOT EXISTS patient_viewable (
    user_id INTEGER NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    granted_at TEXT NOT NULL, PRIMARY KEY(user_id, patient_id)
);
CREATE TABLE IF NOT EXISTS appointments (
    appointment_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    provider_user_id INTEGER REFERENCES app_users(user_id),
    starts_at TEXT NOT NULL, appointment_type TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '', department TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'scheduled', summary TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_appointments_patient_date ON appointments(patient_id, starts_at);
CREATE INDEX IF NOT EXISTS ix_appointments_provider_date ON appointments(provider_user_id, starts_at);
CREATE TABLE IF NOT EXISTS patient_records (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    record_type TEXT NOT NULL CHECK(record_type IN (
        'allergy','immunization','history','service_history','device','problem','diet',
        'procedure','lab','micro_lab','note','vital','extramural','imaging','correspondence')),
    occurred_at TEXT, title TEXT NOT NULL DEFAULT '', payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_records_patient_type_date ON patient_records(patient_id, record_type, occurred_at);
CREATE TABLE IF NOT EXISTS patient_images (
    image_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON DELETE CASCADE,
    image_url TEXT NOT NULL, caption TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS portal_sessions (
    session_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES app_users(user_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL
);
"#;

pub const ROLES: [&str; 3] = ["read", "write", "admin"];

#[derive(Debug, Clone, Serialize)]
pub struct Principal {
    pub actor: String,
    pub role: String,
    pub token_id: i64,
}

impl Principal {
    pub fn has(&self, role: &str) -> bool {
        let rank = |r: &str| ROLES.iter().position(|x| *x == r).unwrap_or(0);
        rank(&self.role) >= rank(role)
    }
    pub fn require(&self, role: &str) -> Result<()> {
        if self.has(role) {
            Ok(())
        } else {
            Err(ClinquiryError::forbidden(format!("role '{role}' required")))
        }
    }
}

#[derive(Clone)]
pub struct Store {
    pub pool: SqlitePool,
    pub database: String,
}

pub fn row_to_value(row: &SqliteRow) -> Value {
    let mut map = serde_json::Map::new();
    for col in row.columns() {
        let name = col.name();
        let ty = col.type_info().name();
        let value = match ty {
            "INTEGER" | "INT" | "BIGINT" => row
                .try_get::<Option<i64>, _>(name)
                .ok()
                .flatten()
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            "REAL" | "FLOAT" => row
                .try_get::<Option<f64>, _>(name)
                .ok()
                .flatten()
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            _ => row
                .try_get::<Option<String>, _>(name)
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null),
        };
        map.insert(name.to_string(), value);
    }
    Value::Object(map)
}

impl Store {
    pub async fn open(database: impl AsRef<Path>) -> Result<Self> {
        let database = database.as_ref().to_string_lossy().to_string();
        let options = SqliteConnectOptions::from_str(&format!("sqlite://{database}"))
            .map_err(|e| ClinquiryError::Other(e.to_string()))?
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;
        sqlx::query("PRAGMA foreign_keys=ON").execute(&pool).await?;
        for stmt in CORE_SCHEMA.split(';') {
            let stmt = stmt.trim();
            if !stmt.is_empty() {
                sqlx::query(stmt).execute(&pool).await?;
            }
        }
        for stmt in APP_SCHEMA.split(';') {
            let stmt = stmt.trim();
            if !stmt.is_empty() {
                sqlx::query(stmt).execute(&pool).await?;
            }
        }
        Ok(Self { pool, database })
    }

    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        entity_type: &str,
        entity_id: Option<String>,
        details: Option<&Value>,
    ) -> Result<()> {
        let payload = serde_json::to_string(&scrub(details))?;
        sqlx::query(
            "INSERT INTO audit_log(actor,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?)",
        )
        .bind(actor)
        .bind(action)
        .bind(entity_type)
        .bind(entity_id)
        .bind(payload)
        .bind(utc_now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn audit_events(
        &self,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
        limit: &Value,
    ) -> Result<Vec<Value>> {
        let limit = parse_int(limit, "limit", Some(1), Some(1000))?;
        let rows = if let Some(entity_type) = entity_type {
            if let Some(entity_id) = entity_id {
                sqlx::query(
                    "SELECT * FROM audit_log WHERE entity_type=? AND entity_id=? ORDER BY event_id DESC LIMIT ?",
                )
                .bind(entity_type)
                .bind(entity_id)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            } else {
                sqlx::query(
                    "SELECT * FROM audit_log WHERE entity_type=? ORDER BY event_id DESC LIMIT ?",
                )
                .bind(entity_type)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
        } else {
            sqlx::query("SELECT * FROM audit_log ORDER BY event_id DESC LIMIT ?")
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
        };
        let mut out = Vec::new();
        for row in rows {
            let mut value = row_to_value(&row);
            if let Some(details) = value.get("details").and_then(|v| v.as_str()) {
                value["details"] = serde_json::from_str(details).unwrap_or(json!({}));
            }
            out.push(value);
        }
        Ok(out)
    }

    fn digest(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    pub async fn create_token(&self, actor: &str, role: &str) -> Result<String> {
        if !actor_ok(actor) {
            return Err(ClinquiryError::bad(
                "actor must be 1-64 characters of A-Z a-z 0-9 . _ @ -",
            ));
        }
        if !ROLES.contains(&role) {
            return Err(ClinquiryError::bad(format!(
                "role must be one of {}",
                ROLES.join(", ")
            )));
        }
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw);
        let result = sqlx::query(
            "INSERT INTO api_tokens(actor,role,token_sha256,created_at) VALUES(?,?,?,?)",
        )
        .bind(actor)
        .bind(role)
        .bind(Self::digest(&token))
        .bind(utc_now())
        .execute(&self.pool)
        .await?;
        self.audit(
            "cli",
            "create_token",
            "api_token",
            Some(result.last_insert_rowid().to_string()),
            Some(&json!({"actor": actor, "role": role})),
        )
        .await?;
        Ok(token)
    }

    pub async fn revoke_token(&self, token_id: i64) -> Result<()> {
        let result = sqlx::query(
            "UPDATE api_tokens SET revoked_at=? WHERE token_id=? AND revoked_at IS NULL",
        )
        .bind(utc_now())
        .bind(token_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(ClinquiryError::not_found(format!(
                "no active token {token_id}"
            )));
        }
        self.audit(
            "cli",
            "revoke_token",
            "api_token",
            Some(token_id.to_string()),
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn list_tokens(&self) -> Result<Vec<Value>> {
        let rows = sqlx::query(
            "SELECT token_id,actor,role,created_at,revoked_at FROM api_tokens ORDER BY token_id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(row_to_value).collect())
    }

    pub async fn authenticate(&self, token: &str) -> Result<Option<Principal>> {
        if token.is_empty() || token.len() > 256 {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT token_id,actor,role FROM api_tokens WHERE token_sha256=? AND revoked_at IS NULL",
        )
        .bind(Self::digest(token))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| Principal {
            actor: r.get("actor"),
            role: r.get("role"),
            token_id: r.get("token_id"),
        }))
    }
}

pub fn is_unique_conflict(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Database(db) if db.message().contains("UNIQUE") || db.code().as_deref() == Some("2067"))
}
