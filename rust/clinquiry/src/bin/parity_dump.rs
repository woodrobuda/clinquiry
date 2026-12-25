// Copyright 2026 Roy Woods
//! Dump deterministic procedure/API-shaped outputs from a frozen SQLite fixture.
use clinquiry::passwords::verify_password;
use clinquiry::procedures as proc;
use clinquiry::Clinquiry;
use serde_json::{json, Value};
use std::env;

fn strip_times(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "created_at"
                        | "updated_at"
                        | "granted_at"
                        | "added_at"
                        | "locked_until"
                        | "last_seen_at"
                ) {
                    continue;
                }
                out.insert(k.clone(), strip_times(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(strip_times).collect()),
        other => other.clone(),
    }
}

#[tokio::main]
async fn main() {
    let db = env::args().nth(1).expect("database path");
    let service = Clinquiry::open(&db).await.expect("open db");
    let encoded =
        "scrypt$16384$8$1$AAECAwQFBgcICQoLDA0ODw==$XoAkckypRdvpQKRRfAee3L6RGGsH2bh4lASTCfOrHuQ=";
    let dump = json!({
        "scrypt_ok": verify_password("correct-horse-battery", Some(encoded)),
        "scrypt_bad": verify_password("wrong-password-12", Some(encoded)),
        "admin_search": strip_times(&json!(service.search_patients("admin1", "", "", "", &json!(50)).await.unwrap())),
        "prov_search": strip_times(&json!(service.search_patients("prov1", "", "", "", &json!(50)).await.unwrap())),
        "get_user_name": proc::get_user_name(&service, "prov1").await.unwrap(),
        "avaiblelist": strip_times(&json!(proc::avaiblelist(&service, "prov1", 200).await.unwrap())),
        "filteredlist": strip_times(&json!(proc::filteredlist(&service, "prov1", "Ex").await.unwrap())),
        "appointmentlist": strip_times(&json!(proc::appointmentlist(&service, "prov1", Some("2026-12-03")).await.unwrap())),
        "getdemographics": strip_times(&proc::getdemographics(&service, "prov1", 1).await.unwrap()),
        "get_patient_name": proc::get_patient_name(&service, "prov1", 1).await.unwrap(),
        "get_patient_info": strip_times(&proc::get_patient_info(&service, "prov1", 1, "laboratory").await.unwrap()),
        "idor_hidden": service.patient_profile(2, "prov1").await.is_err(),
        "records": strip_times(&json!(service.list_records(1, "prov1", Some("lab"), &json!(50)).await.unwrap())),
    });
    println!("{}", serde_json::to_string_pretty(&dump).unwrap());
}
