// Copyright 2026 Roy Woods
//! Fresh synthetic demo data. Values are generated here; nothing is copied from legacy files.
use crate::error::Result;
use crate::service::Clinquiry;
use serde_json::{json, Value};
use time::{Date, Duration, Month, OffsetDateTime, Time};

const FIRST: &[&str] = &[
    "Avery", "Blake", "Casey", "Devon", "Emery", "Finley", "Harper", "Jordan", "Kendall", "Logan",
    "Morgan", "Quinn", "Riley", "Rowan", "Sawyer", "Taylor",
];
const LAST: &[&str] = &[
    "Example",
    "Sample",
    "Testcase",
    "Placeholder",
    "Fictional",
    "Demoson",
    "Mockley",
    "Synthwood",
];
const TYPES: &[&str] = &[
    "note",
    "problem",
    "lab",
    "micro_lab",
    "procedure",
    "imaging",
    "extramural",
    "correspondence",
    "vital",
    "allergy",
];

/// Tiny LCG so demo generation is deterministic without matching CPython's MT19937.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0
    }
    fn randrange(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn choice<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.randrange(items.len() as u64) as usize]
    }
}

pub fn synthetic_patients(count: usize, seed: u64) -> Vec<Value> {
    let mut rng = Rng(seed);
    let mut people = Vec::new();
    for i in 1..=count {
        let born = Date::from_calendar_date(1940, Month::January, 1).unwrap()
            + Duration::days(rng.randrange(365 * 70) as i64);
        people.push(json!({
            "mrn": format!("DEMO-{i:04}"),
            "first_name": rng.choice(FIRST),
            "last_name": rng.choice(LAST),
            "birth_date": born.to_string(),
            "sex": rng.choice(&["F", "M", "X"]),
            "language": "English",
            "address": format!("{} Example Street", 100 + rng.randrange(899)),
            "city": "Testville",
            "state": "ZZ",
            "postal_code": "00000",
            "phone": format!("555-01{:02}", rng.randrange(100)),
        }));
    }
    people
}

fn synthetic_records(rng: &mut Rng, count: usize) -> Vec<Value> {
    let base = OffsetDateTime::new_utc(
        Date::from_calendar_date(2026, Month::January, 5).unwrap(),
        Time::from_hms(9, 0, 0).unwrap(),
    );
    (0..count)
        .map(|_| {
            let kind = *rng.choice(TYPES);
            json!({
                "record_type": kind,
                "occurred_at": (base + Duration::days(rng.randrange(300) as i64))
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default(),
                "title": format!("Synthetic {} entry", kind.replace('_', " ")),
                "payload": {"text": "Fabricated demonstration content.", "status": "final"}
            })
        })
        .collect()
}

pub async fn seed_demo(
    service: &Clinquiry,
    admin_actor: &str,
    provider_username: &str,
    count: usize,
) -> Result<Value> {
    if !service
        .search_patients(admin_actor, "DEMO-0001", "", "", &json!(1))
        .await?
        .is_empty()
    {
        return Ok(json!({"status": "already seeded"}));
    }
    let provider = if let Some(user) = service.user_by_username(provider_username).await? {
        user
    } else {
        service
            .create_user(
                provider_username,
                "Demo Provider",
                "provider",
                None,
                admin_actor,
            )
            .await?
    };
    let mut rng = Rng(7);
    let mut created = Vec::new();
    for (index, person) in synthetic_patients(count, 20261113).into_iter().enumerate() {
        let patient = service.create_patient(&person, admin_actor).await?;
        let pid = patient["patient_id"].as_i64().unwrap();
        created.push(pid);
        for record in synthetic_records(&mut rng, 4) {
            service.add_record(pid, &record, admin_actor).await?;
        }
        service
            .add_appointment(
                &json!({
                    "patient_id": pid,
                    "provider_user_id": provider["user_id"],
                    "starts_at": format!("2026-12-{:02}T{:02}:00:00+00:00", (index % 20) + 1, 9 + index % 8),
                    "appointment_type": "follow-up",
                    "provider": "Demo Provider",
                    "summary": "Synthetic appointment"
                }),
                admin_actor,
            )
            .await?;
        if index % 2 == 0 {
            service
                .set_viewable(
                    provider["user_id"].as_i64().unwrap(),
                    pid,
                    true,
                    admin_actor,
                )
                .await?;
        }
    }
    Ok(
        json!({"status": "seeded", "patients": created.len(), "provider_user_id": provider["user_id"]}),
    )
}
