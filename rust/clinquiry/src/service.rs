// Copyright 2026 Roy Woods
use crate::error::{ClinquiryError, Result};
use crate::parse::{actor_ok, parse_int, parse_text, utc_now};
use crate::passwords::hash_password;
use crate::store::{is_unique_conflict, row_to_value, Store};
use serde_json::{json, Value};
use sqlx::Row;
use time::format_description::well_known::Iso8601;
use time::{Date, OffsetDateTime, PrimitiveDateTime};
use url::Url;

pub const RECORD_TYPES: &[&str] = &[
    "allergy",
    "immunization",
    "history",
    "service_history",
    "device",
    "problem",
    "diet",
    "procedure",
    "lab",
    "micro_lab",
    "note",
    "vital",
    "extramural",
    "imaging",
    "correspondence",
];
pub const USER_ROLES: &[&str] = &["provider", "admin"];
pub const APPOINTMENT_STATUSES: &[&str] =
    &["scheduled", "arrived", "completed", "cancelled", "no-show"];
const PATIENT_FIELDS: &[&str] = &[
    "mrn",
    "first_name",
    "middle_name",
    "last_name",
    "suffix",
    "birth_date",
    "sex",
    "language",
    "address",
    "city",
    "state",
    "postal_code",
    "phone",
];

fn iso_datetime(value: &str, field: &str) -> Result<String> {
    let normalised = value.replace('Z', "+00:00");
    OffsetDateTime::parse(&normalised, &Iso8601::DEFAULT)
        .map(|d| {
            d.format(&Iso8601::DEFAULT)
                .unwrap_or_else(|_| normalised.clone())
        })
        .or_else(|_| PrimitiveDateTime::parse(value, &Iso8601::DEFAULT).map(|d| d.to_string()))
        .map_err(|_| ClinquiryError::bad(format!("{field} must be an ISO-8601 date-time")))
}

fn iso_date(value: &str, field: &str) -> Result<String> {
    Date::parse(
        value,
        &time::format_description::parse_borrowed::<2>("[year]-[month]-[day]").unwrap(),
    )
    .map(|d| d.to_string())
    .map_err(|_| ClinquiryError::bad(format!("{field} must be an ISO-8601 date (YYYY-MM-DD)")))
}

fn map_sql(err: sqlx::Error) -> ClinquiryError {
    if is_unique_conflict(&err) {
        ClinquiryError::Conflict
    } else {
        ClinquiryError::Sqlx(err)
    }
}

#[derive(Clone)]
pub struct Clinquiry {
    pub store: Store,
}

impl Clinquiry {
    pub async fn open(database: impl AsRef<std::path::Path>) -> Result<Self> {
        Ok(Self {
            store: Store::open(database).await?,
        })
    }

    pub fn database(&self) -> &str {
        &self.store.database
    }

    pub async fn create_user(
        &self,
        username: &str,
        display_name: &str,
        role: &str,
        password: Option<&str>,
        actor: &str,
    ) -> Result<Value> {
        let username = parse_text(Some(&json!(username)), "username", 64, true)?;
        if !actor_ok(&username) {
            return Err(ClinquiryError::bad(
                "username must be 1-64 characters of A-Z a-z 0-9 . _ @ -",
            ));
        }
        if !USER_ROLES.contains(&role) {
            return Err(ClinquiryError::bad("role must be provider or admin"));
        }
        let hashed = match password {
            Some(pw) => Some(hash_password(pw).map_err(ClinquiryError::Value)?),
            None => None,
        };
        let display = parse_text(Some(&json!(display_name)), "display_name", 120, false)?;
        let result = sqlx::query(
            "INSERT INTO app_users(username,display_name,role,password_hash,created_at) VALUES(?,?,?,?,?)",
        )
        .bind(&username)
        .bind(display)
        .bind(role)
        .bind(hashed)
        .bind(utc_now())
        .execute(&self.store.pool)
        .await
        .map_err(map_sql)?;
        let user_id = result.last_insert_rowid();
        self.store
            .audit(
                actor,
                "create_user",
                "user",
                Some(user_id.to_string()),
                Some(&json!({"username": username, "role": role})),
            )
            .await?;
        self.public_user(user_id).await
    }

    pub async fn set_password(&self, username: &str, password: &str, actor: &str) -> Result<()> {
        let hashed = hash_password(password).map_err(ClinquiryError::Value)?;
        let result = sqlx::query(
            "UPDATE app_users SET password_hash=?, failed_logins=0, locked_until=NULL WHERE username=?",
        )
        .bind(hashed)
        .bind(username)
        .execute(&self.store.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(ClinquiryError::not_found(format!(
                "unknown user {username}"
            )));
        }
        sqlx::query("DELETE FROM portal_sessions WHERE user_id=(SELECT user_id FROM app_users WHERE username=?)")
            .bind(username)
            .execute(&self.store.pool)
            .await?;
        self.store
            .audit(
                actor,
                "set_password",
                "user",
                Some(username.to_string()),
                None,
            )
            .await?;
        Ok(())
    }

    async fn public_user(&self, user_id: i64) -> Result<Value> {
        let row = sqlx::query(
            "SELECT user_id,username,display_name,role,active,created_at FROM app_users WHERE user_id=?",
        )
        .bind(user_id)
        .fetch_optional(&self.store.pool)
        .await?;
        row.map(|r| row_to_value(&r))
            .ok_or_else(|| ClinquiryError::not_found(format!("Unknown user id {user_id}")))
    }

    pub async fn user_by_username(&self, username: &str) -> Result<Option<Value>> {
        let row = sqlx::query("SELECT * FROM app_users WHERE username=?")
            .bind(username)
            .fetch_optional(&self.store.pool)
            .await?;
        Ok(row.map(|r| row_to_value(&r)))
    }

    async fn acting_user(&self, actor: &str) -> Result<Value> {
        let row = sqlx::query("SELECT * FROM app_users WHERE username=? AND active=1")
            .bind(actor)
            .fetch_optional(&self.store.pool)
            .await?;
        row.map(|r| row_to_value(&r)).ok_or_else(|| {
            ClinquiryError::forbidden("authenticated actor is not an active Clinquiry user")
        })
    }

    pub async fn is_admin(&self, actor: &str) -> Result<bool> {
        Ok(self.acting_user(actor).await?["role"] == "admin")
    }

    pub async fn can_view(&self, actor: &str, patient_id: i64) -> Result<bool> {
        let user = self.acting_user(actor).await?;
        if user["role"] == "admin" {
            let row = sqlx::query("SELECT 1 FROM patients WHERE patient_id=?")
                .bind(patient_id)
                .fetch_optional(&self.store.pool)
                .await?;
            return Ok(row.is_some());
        }
        let user_id = user["user_id"].as_i64().unwrap_or(0);
        let row = sqlx::query("SELECT 1 FROM patient_viewable WHERE user_id=? AND patient_id=?")
            .bind(user_id)
            .bind(patient_id)
            .fetch_optional(&self.store.pool)
            .await?;
        Ok(row.is_some())
    }

    async fn require_view(&self, actor: &str, patient_id: i64) -> Result<Value> {
        if !self.can_view(actor, patient_id).await? {
            return Err(ClinquiryError::not_found(format!(
                "Unknown patient id {patient_id}"
            )));
        }
        let row = sqlx::query("SELECT * FROM patients WHERE patient_id=?")
            .bind(patient_id)
            .fetch_one(&self.store.pool)
            .await?;
        Ok(row_to_value(&row))
    }

    async fn require_admin(&self, actor: &str) -> Result<()> {
        if !self.is_admin(actor).await? {
            return Err(ClinquiryError::forbidden("Clinquiry admin user required"));
        }
        Ok(())
    }

    pub async fn create_patient(&self, data: &Value, actor: &str) -> Result<Value> {
        let obj = data
            .as_object()
            .ok_or_else(|| ClinquiryError::bad("body must be a JSON object"))?;
        let extra: Vec<_> = obj
            .keys()
            .filter(|k| !PATIENT_FIELDS.contains(&k.as_str()))
            .cloned()
            .collect();
        if !extra.is_empty() {
            let mut extra = extra;
            extra.sort();
            return Err(ClinquiryError::bad(format!(
                "Unsupported patient fields: {}",
                extra.join(", ")
            )));
        }
        let mut values = Vec::new();
        for field in PATIENT_FIELDS {
            values.push(parse_text(obj.get(*field), field, 200, false)?);
        }
        if values[0].is_empty() || values[1].is_empty() || values[3].is_empty() {
            return Err(ClinquiryError::bad(
                "mrn, first_name, and last_name are required",
            ));
        }
        let birth = if values[5].is_empty() {
            None
        } else {
            Some(iso_date(&values[5], "birth_date")?)
        };
        self.require_admin(actor).await?;
        let stamp = utc_now();
        let result = sqlx::query(
            "INSERT INTO patients(mrn,first_name,middle_name,last_name,suffix,birth_date,sex,language,address,city,state,postal_code,phone,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&values[0])
        .bind(&values[1])
        .bind(&values[2])
        .bind(&values[3])
        .bind(&values[4])
        .bind(birth)
        .bind(&values[6])
        .bind(&values[7])
        .bind(&values[8])
        .bind(&values[9])
        .bind(&values[10])
        .bind(&values[11])
        .bind(&values[12])
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.store.pool)
        .await
        .map_err(map_sql)?;
        let pid = result.last_insert_rowid();
        self.store
            .audit(
                actor,
                "create_patient",
                "patient",
                Some(pid.to_string()),
                None,
            )
            .await?;
        let row = sqlx::query("SELECT * FROM patients WHERE patient_id=?")
            .bind(pid)
            .fetch_one(&self.store.pool)
            .await?;
        Ok(row_to_value(&row))
    }

    pub async fn search_patients(
        &self,
        actor: &str,
        mrn: &str,
        first_name: &str,
        last_name: &str,
        limit: &Value,
    ) -> Result<Vec<Value>> {
        let limit = parse_int(limit, "limit", Some(1), Some(200))?;
        let mrn = parse_text(Some(&json!(mrn)), "mrn", 100, false)?;
        let first_name = parse_text(Some(&json!(first_name)), "first_name", 100, false)?;
        let last_name = parse_text(Some(&json!(last_name)), "last_name", 100, false)?;
        let user = self.acting_user(actor).await?;
        let admin = if user["role"] == "admin" { 1 } else { 0 };
        let user_id = user["user_id"].as_i64().unwrap_or(0);
        let rows = sqlx::query(
            "SELECT p.* FROM patients p WHERE (?=1 OR EXISTS(SELECT 1 FROM patient_viewable v WHERE v.patient_id=p.patient_id AND v.user_id=?)) AND (?='' OR p.mrn LIKE ?) AND (?='' OR p.first_name LIKE ?) AND (?='' OR p.last_name LIKE ?) ORDER BY p.last_name, p.first_name LIMIT ?",
        )
        .bind(admin)
        .bind(user_id)
        .bind(&mrn)
        .bind(format!("%{mrn}%"))
        .bind(&first_name)
        .bind(format!("%{first_name}%"))
        .bind(&last_name)
        .bind(format!("%{last_name}%"))
        .bind(limit)
        .fetch_all(&self.store.pool)
        .await?;
        self.store
            .audit(
                actor,
                "search_patients",
                "patient",
                None,
                Some(&json!({"results": rows.len()})),
            )
            .await?;
        Ok(rows.iter().map(row_to_value).collect())
    }

    pub async fn patient_profile(&self, patient_id: i64, actor: &str) -> Result<Value> {
        let patient = self.require_view(actor, patient_id).await?;
        self.store
            .audit(
                actor,
                "read_patient",
                "patient",
                Some(patient_id.to_string()),
                None,
            )
            .await?;
        Ok(patient)
    }

    pub async fn update_safety(
        &self,
        patient_id: i64,
        actor: &str,
        caution_bits: Option<&Value>,
        adverse_reactions: Option<&Value>,
    ) -> Result<Value> {
        if caution_bits.is_none() && adverse_reactions.is_none() {
            return Err(ClinquiryError::bad(
                "provide caution_bits or adverse_reactions",
            ));
        }
        self.require_view(actor, patient_id).await?;
        if let Some(bits) = caution_bits {
            let bits = parse_int(bits, "caution_bits", Some(0), Some(2_i64.pow(31) - 1))?;
            sqlx::query("UPDATE patients SET caution_bits=?,updated_at=? WHERE patient_id=?")
                .bind(bits)
                .bind(utc_now())
                .bind(patient_id)
                .execute(&self.store.pool)
                .await?;
        }
        if let Some(text) = adverse_reactions {
            let text = parse_text(Some(text), "adverse_reactions", 2000, false)?;
            sqlx::query("UPDATE patients SET adverse_reactions=?,updated_at=? WHERE patient_id=?")
                .bind(text)
                .bind(utc_now())
                .bind(patient_id)
                .execute(&self.store.pool)
                .await?;
        }
        self.store
            .audit(
                actor,
                "update_safety",
                "patient",
                Some(patient_id.to_string()),
                None,
            )
            .await?;
        let row = sqlx::query("SELECT * FROM patients WHERE patient_id=?")
            .bind(patient_id)
            .fetch_one(&self.store.pool)
            .await?;
        Ok(row_to_value(&row))
    }

    async fn user_scope(&self, actor: &str, user_id: i64) -> Result<()> {
        let acting = self.acting_user(actor).await?;
        if acting["role"] != "admin" && acting["user_id"].as_i64() != Some(user_id) {
            return Err(ClinquiryError::not_found(format!(
                "Unknown user id {user_id}"
            )));
        }
        self.public_user(user_id).await?;
        Ok(())
    }

    async fn list_patients(&self, table: &str, user_id: i64) -> Result<Vec<Value>> {
        let sql = if table == "patient_viewable" {
            "SELECT p.* FROM patients p JOIN patient_viewable x ON x.patient_id=p.patient_id WHERE x.user_id=? ORDER BY p.last_name,p.first_name"
        } else {
            "SELECT p.* FROM patients p JOIN patient_lists x ON x.patient_id=p.patient_id JOIN patient_viewable v ON v.patient_id=p.patient_id AND v.user_id=x.user_id WHERE x.user_id=? ORDER BY p.last_name,p.first_name"
        };
        let rows = sqlx::query(sql)
            .bind(user_id)
            .fetch_all(&self.store.pool)
            .await?;
        Ok(rows.iter().map(row_to_value).collect())
    }

    pub async fn update_patient_list(
        &self,
        user_id: i64,
        patient_id: i64,
        add: bool,
        actor: &str,
    ) -> Result<Vec<Value>> {
        self.user_scope(actor, user_id).await?;
        self.require_view(actor, patient_id).await?;
        if add {
            sqlx::query("INSERT OR IGNORE INTO patient_lists VALUES(?,?,?)")
                .bind(user_id)
                .bind(patient_id)
                .bind(utc_now())
                .execute(&self.store.pool)
                .await?;
        } else {
            sqlx::query("DELETE FROM patient_lists WHERE user_id=? AND patient_id=?")
                .bind(user_id)
                .bind(patient_id)
                .execute(&self.store.pool)
                .await?;
        }
        self.store
            .audit(
                actor,
                if add {
                    "add_to_patient_list"
                } else {
                    "remove_from_patient_list"
                },
                "patient",
                Some(patient_id.to_string()),
                Some(&json!({"user_id": user_id})),
            )
            .await?;
        self.list_patients("patient_lists", user_id).await
    }

    pub async fn set_viewable(
        &self,
        user_id: i64,
        patient_id: i64,
        viewable: bool,
        actor: &str,
    ) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        self.public_user(user_id).await?;
        let exists = sqlx::query("SELECT 1 FROM patients WHERE patient_id=?")
            .bind(patient_id)
            .fetch_optional(&self.store.pool)
            .await?;
        if exists.is_none() {
            return Err(ClinquiryError::not_found(format!(
                "Unknown patient id {patient_id}"
            )));
        }
        if viewable {
            sqlx::query("INSERT OR IGNORE INTO patient_viewable VALUES(?,?,?)")
                .bind(user_id)
                .bind(patient_id)
                .bind(utc_now())
                .execute(&self.store.pool)
                .await?;
        } else {
            sqlx::query("DELETE FROM patient_viewable WHERE user_id=? AND patient_id=?")
                .bind(user_id)
                .bind(patient_id)
                .execute(&self.store.pool)
                .await?;
            sqlx::query("DELETE FROM patient_lists WHERE user_id=? AND patient_id=?")
                .bind(user_id)
                .bind(patient_id)
                .execute(&self.store.pool)
                .await?;
        }
        self.store
            .audit(
                actor,
                if viewable {
                    "grant_view"
                } else {
                    "revoke_view"
                },
                "patient",
                Some(patient_id.to_string()),
                Some(&json!({"user_id": user_id})),
            )
            .await?;
        self.list_patients("patient_viewable", user_id).await
    }

    pub async fn list_user_patients(
        &self,
        user_id: i64,
        viewable: bool,
        actor: &str,
    ) -> Result<Vec<Value>> {
        self.user_scope(actor, user_id).await?;
        let rows = self
            .list_patients(
                if viewable {
                    "patient_viewable"
                } else {
                    "patient_lists"
                },
                user_id,
            )
            .await?;
        self.store
            .audit(
                actor,
                "read_patient_list",
                "user",
                Some(user_id.to_string()),
                Some(&json!({"viewable": viewable})),
            )
            .await?;
        Ok(rows)
    }

    fn record_row(row: &sqlx::sqlite::SqliteRow) -> Result<Value> {
        let mut value = row_to_value(row);
        if let Some(payload) = value.get("payload").and_then(|v| v.as_str()) {
            value["payload"] = serde_json::from_str(payload)?;
        }
        Ok(value)
    }

    pub async fn add_record(&self, patient_id: i64, data: &Value, actor: &str) -> Result<Value> {
        let record_type = data
            .get("record_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !RECORD_TYPES.contains(&record_type) {
            return Err(ClinquiryError::bad("unsupported record_type"));
        }
        let payload = data.get("payload").cloned().unwrap_or(json!({}));
        if !payload.is_object() {
            return Err(ClinquiryError::bad("payload must be a JSON object"));
        }
        let encoded = serde_json::to_string(&sort_json(&payload))?;
        if encoded.len() > 65536 {
            return Err(ClinquiryError::bad("payload exceeds 64 KiB"));
        }
        let when = match data
            .get("occurred_at")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            Some(v) => Some(iso_datetime(v, "occurred_at")?),
            None => None,
        };
        self.require_view(actor, patient_id).await?;
        let title = parse_text(data.get("title"), "title", 200, false)?;
        let result = sqlx::query(
            "INSERT INTO patient_records(patient_id,record_type,occurred_at,title,payload,created_at) VALUES(?,?,?,?,?,?)",
        )
        .bind(patient_id)
        .bind(record_type)
        .bind(when)
        .bind(title)
        .bind(encoded)
        .bind(utc_now())
        .execute(&self.store.pool)
        .await?;
        let rid = result.last_insert_rowid();
        self.store
            .audit(
                actor,
                "add_record",
                "patient",
                Some(patient_id.to_string()),
                Some(&json!({"record_id": rid, "record_type": record_type})),
            )
            .await?;
        let row = sqlx::query("SELECT * FROM patient_records WHERE record_id=?")
            .bind(rid)
            .fetch_one(&self.store.pool)
            .await?;
        Self::record_row(&row)
    }

    pub async fn list_records(
        &self,
        patient_id: i64,
        actor: &str,
        record_type: Option<&str>,
        limit: &Value,
    ) -> Result<Vec<Value>> {
        let limit = parse_int(limit, "limit", Some(1), Some(1000))?;
        let types: Vec<String> = if let Some(kind) = record_type {
            if !RECORD_TYPES.contains(&kind) {
                return Err(ClinquiryError::bad("unsupported record_type"));
            }
            vec![kind.to_string()]
        } else {
            let mut all: Vec<String> = RECORD_TYPES.iter().map(|s| s.to_string()).collect();
            all.sort();
            all
        };
        self.records_of_types(patient_id, actor, &types, limit, "read_records")
            .await
    }

    pub async fn records_of_types(
        &self,
        patient_id: i64,
        actor: &str,
        types: &[String],
        limit: i64,
        action: &str,
    ) -> Result<Vec<Value>> {
        self.require_view(actor, patient_id).await?;
        let encoded = serde_json::to_string(types)?;
        let rows = sqlx::query(
            "SELECT * FROM patient_records WHERE patient_id=? AND record_type IN (SELECT value FROM json_each(?)) ORDER BY occurred_at DESC, record_id DESC LIMIT ?",
        )
        .bind(patient_id)
        .bind(encoded)
        .bind(limit)
        .fetch_all(&self.store.pool)
        .await?;
        let mut out = Vec::new();
        for row in &rows {
            out.push(Self::record_row(row)?);
        }
        self.store
            .audit(
                actor,
                action,
                "patient",
                Some(patient_id.to_string()),
                Some(&json!({"types": types, "results": out.len()})),
            )
            .await?;
        Ok(out)
    }

    pub async fn search_records(
        &self,
        query: &str,
        actor: &str,
        record_type: Option<&str>,
        limit: &Value,
    ) -> Result<Vec<Value>> {
        let query = parse_text(Some(&json!(query)), "q", 200, true)?;
        if let Some(kind) = record_type {
            if !RECORD_TYPES.contains(&kind) {
                return Err(ClinquiryError::bad("unsupported record_type"));
            }
        }
        let limit = parse_int(limit, "limit", Some(1), Some(500))?;
        let pattern = format!("%{query}%");
        let user = self.acting_user(actor).await?;
        let admin = if user["role"] == "admin" { 1 } else { 0 };
        let user_id = user["user_id"].as_i64().unwrap_or(0);
        let kind = record_type.unwrap_or("");
        let rows = sqlx::query(
            "SELECT r.* FROM patient_records r JOIN patients p ON p.patient_id=r.patient_id WHERE (?=1 OR EXISTS(SELECT 1 FROM patient_viewable v WHERE v.patient_id=p.patient_id AND v.user_id=?)) AND (r.title LIKE ? OR r.payload LIKE ? OR p.mrn LIKE ? OR p.first_name LIKE ? OR p.last_name LIKE ?) AND (? = '' OR r.record_type = ?) ORDER BY r.occurred_at DESC, r.record_id DESC LIMIT ?",
        )
        .bind(admin)
        .bind(user_id)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .bind(kind)
        .bind(kind)
        .bind(limit)
        .fetch_all(&self.store.pool)
        .await?;
        let mut out = Vec::new();
        for row in &rows {
            out.push(Self::record_row(row)?);
        }
        self.store
            .audit(
                actor,
                "search_records",
                "patient",
                None,
                Some(&json!({"results": out.len()})),
            )
            .await?;
        Ok(out)
    }

    pub async fn add_appointment(&self, data: &Value, actor: &str) -> Result<Value> {
        let patient_id = parse_int(
            data.get("patient_id").unwrap_or(&Value::Null),
            "patient_id",
            Some(1),
            None,
        )?;
        let starts_raw = data.get("starts_at").and_then(|v| v.as_str()).unwrap_or("");
        if starts_raw.is_empty() {
            return Err(ClinquiryError::bad("starts_at is required"));
        }
        let starts = iso_datetime(starts_raw, "starts_at")?;
        let status = parse_text(
            Some(&json!(data
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("scheduled"))),
            "status",
            20,
            false,
        )?;
        if !APPOINTMENT_STATUSES.contains(&status.as_str()) {
            return Err(ClinquiryError::bad("unsupported appointment status"));
        }
        self.require_view(actor, patient_id).await?;
        let provider_user_id = match data.get("provider_user_id") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let id = parse_int(v, "provider_user_id", Some(1), None)?;
                self.public_user(id).await?;
                Some(id)
            }
        };
        let result = sqlx::query(
            "INSERT INTO appointments(patient_id,provider_user_id,starts_at,appointment_type,provider,department,status,summary,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
        )
        .bind(patient_id)
        .bind(provider_user_id)
        .bind(starts)
        .bind(parse_text(data.get("appointment_type"), "appointment_type", 80, false)?)
        .bind(parse_text(data.get("provider"), "provider", 120, false)?)
        .bind(parse_text(data.get("department"), "department", 120, false)?)
        .bind(status)
        .bind(parse_text(data.get("summary"), "summary", 2000, false)?)
        .bind(utc_now())
        .execute(&self.store.pool)
        .await?;
        let aid = result.last_insert_rowid();
        self.store
            .audit(
                actor,
                "add_appointment",
                "patient",
                Some(patient_id.to_string()),
                Some(&json!({"appointment_id": aid})),
            )
            .await?;
        let row = sqlx::query("SELECT * FROM appointments WHERE appointment_id=?")
            .bind(aid)
            .fetch_one(&self.store.pool)
            .await?;
        Ok(row_to_value(&row))
    }

    pub async fn list_appointments(
        &self,
        actor: &str,
        patient_id: Option<i64>,
        on_date: Option<&str>,
        limit: &Value,
    ) -> Result<Vec<Value>> {
        let limit = parse_int(limit, "limit", Some(1), Some(1000))?;
        let day = match on_date {
            Some(d) if !d.is_empty() => iso_date(d, "date")?,
            _ => String::new(),
        };
        let user = self.acting_user(actor).await?;
        if let Some(pid) = patient_id {
            self.require_view(actor, pid).await?;
        }
        let admin = if user["role"] == "admin" { 1 } else { 0 };
        let user_id = user["user_id"].as_i64().unwrap_or(0);
        let rows = sqlx::query(
            "SELECT a.* FROM appointments a WHERE (?=1 OR EXISTS(SELECT 1 FROM patient_viewable v WHERE v.patient_id=a.patient_id AND v.user_id=?)) AND (? IS NULL OR a.patient_id=?) AND (?='' OR substr(a.starts_at,1,10)=?) ORDER BY a.starts_at LIMIT ?",
        )
        .bind(admin)
        .bind(user_id)
        .bind(patient_id)
        .bind(patient_id)
        .bind(&day)
        .bind(&day)
        .bind(limit)
        .fetch_all(&self.store.pool)
        .await?;
        self.store
            .audit(
                actor,
                "read_appointments",
                "patient",
                patient_id.map(|p| p.to_string()),
                Some(&json!({"results": rows.len()})),
            )
            .await?;
        Ok(rows.iter().map(row_to_value).collect())
    }

    pub async fn add_image(
        &self,
        patient_id: i64,
        image_url: &Value,
        caption: &Value,
        actor: &str,
    ) -> Result<Value> {
        let url = parse_text(Some(image_url), "image_url", 2000, true)?;
        let parsed = Url::parse(&url)
            .map_err(|_| ClinquiryError::bad("image_url must be an absolute https:// URL"))?;
        if parsed.scheme() != "https" || parsed.host_str().unwrap_or("").is_empty() {
            return Err(ClinquiryError::bad(
                "image_url must be an absolute https:// URL",
            ));
        }
        self.require_view(actor, patient_id).await?;
        let result = sqlx::query(
            "INSERT INTO patient_images(patient_id,image_url,caption,created_at) VALUES(?,?,?,?)",
        )
        .bind(patient_id)
        .bind(&url)
        .bind(parse_text(Some(caption), "caption", 200, false)?)
        .bind(utc_now())
        .execute(&self.store.pool)
        .await?;
        let iid = result.last_insert_rowid();
        self.store
            .audit(
                actor,
                "add_image_reference",
                "patient",
                Some(patient_id.to_string()),
                Some(&json!({"image_id": iid})),
            )
            .await?;
        let row = sqlx::query("SELECT * FROM patient_images WHERE image_id=?")
            .bind(iid)
            .fetch_one(&self.store.pool)
            .await?;
        Ok(row_to_value(&row))
    }

    pub async fn list_images(&self, patient_id: i64, actor: &str) -> Result<Vec<Value>> {
        self.require_view(actor, patient_id).await?;
        let rows = sqlx::query("SELECT * FROM patient_images WHERE patient_id=? ORDER BY image_id")
            .bind(patient_id)
            .fetch_all(&self.store.pool)
            .await?;
        self.store
            .audit(
                actor,
                "read_images",
                "patient",
                Some(patient_id.to_string()),
                None,
            )
            .await?;
        Ok(rows.iter().map(row_to_value).collect())
    }

    pub async fn require_admin_actor(&self, actor: &str) -> Result<()> {
        self.require_admin(actor).await
    }

    pub async fn first_admin(&self) -> Result<String> {
        let row = sqlx::query(
            "SELECT username FROM app_users WHERE role='admin' AND active=1 ORDER BY user_id",
        )
        .fetch_optional(&self.store.pool)
        .await?;
        row.map(|r| r.get::<String, _>("username")).ok_or_else(|| {
            ClinquiryError::bad("create an admin user first (clinquiry create-user --role admin)")
        })
    }
}

fn sort_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for key in keys {
                out.insert(key.clone(), sort_json(&map[&key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json).collect()),
        other => other.clone(),
    }
}
