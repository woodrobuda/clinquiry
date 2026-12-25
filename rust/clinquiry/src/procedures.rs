// Copyright 2026 Roy Woods
//! Rust equivalents of the eight Clinquiry Portal stored procedures.
use crate::error::{ClinquiryError, Result};
use crate::parse::utc_now;
use crate::passwords::{dummy_hash, verify_password};
use crate::service::Clinquiry;
use rand::RngCore;
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::OnceLock;
use time::{Duration, OffsetDateTime, PrimitiveDateTime};

pub const MAX_FAILED_LOGINS: i64 = 5;
pub const LOCKOUT_MINUTES: i64 = 15;
pub const IDLE_TIMEOUT_MINUTES: i64 = 30;
pub const ABSOLUTE_TIMEOUT_HOURS: i64 = 8;

pub const TABS: &[(&str, &[&str])] = &[
    (
        "provider_care",
        &[
            "note",
            "problem",
            "history",
            "vital",
            "allergy",
            "immunization",
            "diet",
            "device",
            "service_history",
        ],
    ),
    ("laboratory", &["lab", "micro_lab"]),
    ("procedures", &["procedure"]),
    ("imaging", &["imaging"]),
    ("extramural", &["extramural"]),
    ("correspondence", &["correspondence"]),
];

pub fn tab_types(tab: &str) -> Option<&'static [&'static str]> {
    TABS.iter()
        .find(|(name, _)| *name == tab)
        .map(|(_, types)| *types)
}

fn dummy() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(dummy_hash)
}

fn parse_ts(value: &str) -> Option<OffsetDateTime> {
    let normalised = value.replace('Z', "+00:00");
    OffsetDateTime::parse(
        &normalised,
        &time::format_description::well_known::Iso8601::DEFAULT,
    )
    .ok()
    .or_else(|| {
        PrimitiveDateTime::parse(
            value,
            &time::format_description::well_known::Iso8601::DEFAULT,
        )
        .ok()
        .map(|d| d.assume_utc())
    })
}

pub async fn ver_log(store: &Clinquiry, username: &str, password: &str) -> Result<Option<Value>> {
    let user = store.user_by_username(username).await?;
    let Some(user) = user else {
        let _ = verify_password(password, Some(dummy()));
        let actor = if username.is_empty() {
            "-".to_string()
        } else {
            username.chars().take(64).collect::<String>()
        };
        store
            .store
            .audit(&actor, "portal_login_failed", "user", None, None)
            .await?;
        return Ok(None);
    };
    let active = user["active"].as_i64().unwrap_or(0) == 1;
    let hash = user["password_hash"].as_str().filter(|s| !s.is_empty());
    if !active || hash.is_none() {
        let _ = verify_password(password, Some(dummy()));
        let actor = if username.is_empty() {
            "-".to_string()
        } else {
            username.chars().take(64).collect::<String>()
        };
        store
            .store
            .audit(&actor, "portal_login_failed", "user", None, None)
            .await?;
        return Ok(None);
    }
    if let Some(locked) = user["locked_until"].as_str() {
        if parse_ts(locked)
            .map(|t| t > OffsetDateTime::now_utc())
            .unwrap_or(false)
        {
            store
                .store
                .audit(
                    user["username"].as_str().unwrap_or(username),
                    "portal_login_locked",
                    "user",
                    user["user_id"].as_i64().map(|v| v.to_string()),
                    None,
                )
                .await?;
            return Ok(None);
        }
    }
    let ok = verify_password(password, hash);
    let user_id = user["user_id"].as_i64().unwrap_or(0);
    let uname = user["username"].as_str().unwrap_or(username).to_string();
    if ok {
        sqlx::query("UPDATE app_users SET failed_logins=0, locked_until=NULL WHERE user_id=?")
            .bind(user_id)
            .execute(&store.store.pool)
            .await?;
        store
            .store
            .audit(
                &uname,
                "portal_login",
                "user",
                Some(user_id.to_string()),
                None,
            )
            .await?;
        return Ok(Some(
            json!({"user_id": user_id, "username": uname, "role": user["role"]}),
        ));
    }
    let failures = user["failed_logins"].as_i64().unwrap_or(0) + 1;
    let locked = if failures >= MAX_FAILED_LOGINS {
        (OffsetDateTime::now_utc() + Duration::minutes(LOCKOUT_MINUTES))
            .format(&time::format_description::well_known::Rfc3339)
            .ok()
    } else {
        None
    };
    sqlx::query("UPDATE app_users SET failed_logins=?, locked_until=? WHERE user_id=?")
        .bind(if locked.is_some() { 0 } else { failures })
        .bind(locked)
        .bind(user_id)
        .execute(&store.store.pool)
        .await?;
    store
        .store
        .audit(
            &uname,
            "portal_login_failed",
            "user",
            Some(user_id.to_string()),
            None,
        )
        .await?;
    Ok(None)
}

pub async fn open_session(store: &Clinquiry, user_id: i64) -> Result<String> {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let sid = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw);
    let now = utc_now();
    sqlx::query("INSERT INTO portal_sessions VALUES(?,?,?,?)")
        .bind(&sid)
        .bind(user_id)
        .bind(&now)
        .bind(&now)
        .execute(&store.store.pool)
        .await?;
    Ok(sid)
}

pub async fn resolve_session(store: &Clinquiry, sid: Option<&str>) -> Result<Option<Value>> {
    let Some(sid) = sid.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let row = sqlx::query(
        "SELECT s.*, u.username, u.role, u.display_name, u.active FROM portal_sessions s JOIN app_users u ON u.user_id=s.user_id WHERE s.session_id=?",
    )
    .bind(sid)
    .fetch_optional(&store.store.pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let now = OffsetDateTime::now_utc();
    let last_seen: String = row.get("last_seen_at");
    let created: String = row.get("created_at");
    let active: i64 = row.get("active");
    let idle = parse_ts(&last_seen)
        .map(|t| now - t > Duration::minutes(IDLE_TIMEOUT_MINUTES))
        .unwrap_or(true);
    let absolute = parse_ts(&created)
        .map(|t| now - t > Duration::hours(ABSOLUTE_TIMEOUT_HOURS))
        .unwrap_or(true);
    if active != 1 || idle || absolute {
        sqlx::query("DELETE FROM portal_sessions WHERE session_id=?")
            .bind(sid)
            .execute(&store.store.pool)
            .await?;
        return Ok(None);
    }
    sqlx::query("UPDATE portal_sessions SET last_seen_at=? WHERE session_id=?")
        .bind(utc_now())
        .bind(sid)
        .execute(&store.store.pool)
        .await?;
    Ok(Some(crate::store::row_to_value(&row)))
}

pub async fn close_session(store: &Clinquiry, sid: Option<&str>, username: &str) -> Result<()> {
    sqlx::query("DELETE FROM portal_sessions WHERE session_id=?")
        .bind(sid.unwrap_or(""))
        .execute(&store.store.pool)
        .await?;
    store
        .store
        .audit(username, "portal_logout", "user", None, None)
        .await?;
    Ok(())
}

pub async fn get_user_name(store: &Clinquiry, username: &str) -> Result<Value> {
    let Some(user) = store.user_by_username(username).await? else {
        return Ok(json!({}));
    };
    Ok(json!({
        "user_id": user["user_id"],
        "username": user["username"],
        "display_name": user["display_name"],
        "role": user["role"],
    }))
}

pub async fn avaiblelist(store: &Clinquiry, username: &str, limit: i64) -> Result<Vec<Value>> {
    store
        .search_patients(username, "", "", "", &json!(limit))
        .await
}

pub async fn get_patient_name(store: &Clinquiry, username: &str, patient_id: i64) -> Result<Value> {
    let patient = store.patient_profile(patient_id, username).await?;
    Ok(json!({
        "patient_id": patient["patient_id"],
        "first_name": patient["first_name"],
        "last_name": patient["last_name"],
        "mrn": patient["mrn"],
    }))
}

pub async fn appointmentlist(
    store: &Clinquiry,
    username: &str,
    day: Option<&str>,
) -> Result<Vec<Value>> {
    let user = store.user_by_username(username).await?;
    let rows = store
        .list_appointments(username, None, day, &json!(500))
        .await?;
    let names = store
        .search_patients(username, "", "", "", &json!(200))
        .await?;
    let uid = user.as_ref().and_then(|u| u["user_id"].as_i64());
    let mut mine = Vec::new();
    for mut row in rows {
        if uid.is_some() && row["provider_user_id"].as_i64() == uid {
            let pid = row["patient_id"].as_i64();
            let patient = names.iter().find(|p| p["patient_id"].as_i64() == pid);
            row["first_name"] = json!(patient.and_then(|p| p["first_name"].as_str()).unwrap_or(""));
            row["last_name"] = json!(patient.and_then(|p| p["last_name"].as_str()).unwrap_or(""));
            mine.push(row);
        }
    }
    Ok(mine)
}

pub async fn filteredlist(
    store: &Clinquiry,
    username: &str,
    last_name: &str,
) -> Result<Vec<Value>> {
    let Some(user) = store.user_by_username(username).await? else {
        return Ok(vec![]);
    };
    let user_id = user["user_id"].as_i64().unwrap_or(0);
    let rows = store.list_user_patients(user_id, false, username).await?;
    let needle = last_name.trim().to_lowercase();
    Ok(rows
        .into_iter()
        .filter(|r| {
            needle.is_empty()
                || r["last_name"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .starts_with(&needle)
        })
        .collect())
}

pub async fn getdemographics(store: &Clinquiry, username: &str, patient_id: i64) -> Result<Value> {
    store.patient_profile(patient_id, username).await
}

pub async fn get_patient_info(
    store: &Clinquiry,
    username: &str,
    patient_id: i64,
    tab: &str,
) -> Result<Value> {
    let Some(types) = tab_types(tab) else {
        return Err(ClinquiryError::bad(tab.to_string()));
    };
    let patient = get_patient_name(store, username, patient_id).await?;
    let types: Vec<String> = types.iter().map(|s| s.to_string()).collect();
    let records = store
        .records_of_types(
            patient_id,
            username,
            &types,
            500,
            &format!("portal_view_{tab}"),
        )
        .await?;
    Ok(json!({"patient": patient, "records": records}))
}
