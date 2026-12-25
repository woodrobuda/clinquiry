// Copyright 2026 Roy Woods
use crate::error::{ClinquiryError, Result};
use serde_json::Value;

pub fn parse_bool(value: &Value, field: &str) -> Result<bool> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Number(n) => {
            if n.as_i64() == Some(0) || n.as_u64() == Some(0) {
                Ok(false)
            } else if n.as_i64() == Some(1) || n.as_u64() == Some(1) {
                Ok(true)
            } else {
                Err(ClinquiryError::bad(format!("{field} must be a boolean")))
            }
        }
        Value::String(s) => {
            let lowered = s.trim().to_ascii_lowercase();
            match lowered.as_str() {
                "true" | "1" | "yes" | "on" => Ok(true),
                "false" | "0" | "no" | "off" => Ok(false),
                _ => Err(ClinquiryError::bad(format!("{field} must be a boolean"))),
            }
        }
        _ => Err(ClinquiryError::bad(format!("{field} must be a boolean"))),
    }
}

pub fn parse_bool_str(value: &str, field: &str) -> Result<bool> {
    parse_bool(&Value::String(value.to_string()), field)
}

pub fn parse_int(
    value: &Value,
    field: &str,
    minimum: Option<i64>,
    maximum: Option<i64>,
) -> Result<i64> {
    if value.is_boolean() || value.is_null() {
        return Err(ClinquiryError::bad(format!("{field} must be an integer")));
    }
    let number = match value {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i
            } else if let Some(f) = n.as_f64() {
                if f.fract() != 0.0 {
                    return Err(ClinquiryError::bad(format!("{field} must be an integer")));
                }
                f as i64
            } else {
                return Err(ClinquiryError::bad(format!("{field} must be an integer")));
            }
        }
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| ClinquiryError::bad(format!("{field} must be an integer")))?,
        _ => return Err(ClinquiryError::bad(format!("{field} must be an integer"))),
    };
    if let Some(min) = minimum {
        if number < min {
            return Err(ClinquiryError::bad(format!("{field} must be >= {min}")));
        }
    }
    if let Some(max) = maximum {
        if number > max {
            return Err(ClinquiryError::bad(format!("{field} must be <= {max}")));
        }
    }
    Ok(number)
}

pub fn parse_int_str(
    value: &str,
    field: &str,
    minimum: Option<i64>,
    maximum: Option<i64>,
) -> Result<i64> {
    parse_int(&Value::String(value.to_string()), field, minimum, maximum)
}

pub fn parse_text(
    value: Option<&Value>,
    field: &str,
    max_length: usize,
    required: bool,
) -> Result<String> {
    let text = match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(_)) => return Err(ClinquiryError::bad(format!("{field} must be text"))),
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => return Err(ClinquiryError::bad(format!("{field} must be text"))),
    };
    if required && text.is_empty() {
        return Err(ClinquiryError::bad(format!("{field} is required")));
    }
    if text.chars().count() > max_length {
        return Err(ClinquiryError::bad(format!(
            "{field} exceeds {max_length} characters"
        )));
    }
    if text
        .chars()
        .any(|ch| (ch as u32) < 32 && ch != '\t' && ch != '\n' && ch != '\r')
    {
        return Err(ClinquiryError::bad(format!(
            "{field} contains control characters"
        )));
    }
    Ok(text)
}

pub fn parse_text_str(
    value: &str,
    field: &str,
    max_length: usize,
    required: bool,
) -> Result<String> {
    parse_text(
        Some(&Value::String(value.to_string())),
        field,
        max_length,
        required,
    )
}

const SENSITIVE_KEYS: &[&str] = &[
    "ssn",
    "password",
    "password_hash",
    "token",
    "secret",
    "api_key",
];

pub fn scrub(details: Option<&Value>) -> Value {
    match details {
        None => Value::Object(Default::default()),
        Some(Value::Object(map)) => {
            let mut clean = serde_json::Map::new();
            for (key, value) in map {
                if SENSITIVE_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k)) {
                    continue;
                }
                let next = if value.is_object() {
                    scrub(Some(value))
                } else {
                    value.clone()
                };
                clean.insert(key.clone(), next);
            }
            Value::Object(clean)
        }
        Some(_) => Value::Object(Default::default()),
    }
}

pub fn utc_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub fn actor_ok(actor: &str) -> bool {
    let re = regex::Regex::new(r"^[A-Za-z0-9._@-]{1,64}$").expect("actor regex");
    re.is_match(actor)
}
