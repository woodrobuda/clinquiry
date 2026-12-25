// Copyright 2026 Roy Woods
//! scrypt hashes compatible with Python hashlib.scrypt (n=2^14, r=8, p=1, dklen=32).
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use scrypt::{scrypt, Params};
use subtle::ConstantTimeEq;

pub const N: u32 = 1 << 14;
pub const R: u32 = 8;
pub const P: u32 = 1;
pub const MIN_LENGTH: usize = 12;
pub const MAX_LENGTH: usize = 256;

fn log_n(n: u32) -> Option<u8> {
    if n == 0 || !n.is_power_of_two() {
        return None;
    }
    Some(n.trailing_zeros() as u8)
}

fn derive(password: &str, salt: &[u8], n: u32, r: u32, p: u32, dklen: usize) -> Option<Vec<u8>> {
    let params = Params::new(log_n(n)?, r, p, dklen).ok()?;
    let mut out = vec![0u8; dklen];
    scrypt(password.as_bytes(), salt, &params, &mut out).ok()?;
    Some(out)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&password.len()) {
        return Err(format!(
            "password must be {MIN_LENGTH}-{MAX_LENGTH} characters"
        ));
    }
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let digest = derive(password, &salt, N, R, P, 32).ok_or_else(|| "scrypt failed".to_string())?;
    Ok(format!(
        "scrypt${N}${R}${P}${}${}",
        STANDARD.encode(salt),
        STANDARD.encode(digest)
    ))
}

pub fn verify_password(password: &str, encoded: Option<&str>) -> bool {
    let Some(encoded) = encoded.filter(|s| !s.is_empty()) else {
        return false;
    };
    if password.len() > MAX_LENGTH {
        return false;
    }
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let (Ok(n), Ok(r), Ok(p)) = (
        parts[1].parse::<u32>(),
        parts[2].parse::<u32>(),
        parts[3].parse::<u32>(),
    ) else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (STANDARD.decode(parts[4]), STANDARD.decode(parts[5])) else {
        return false;
    };
    let Some(actual) = derive(password, &salt, n, r, p, expected.len()) else {
        return false;
    };
    actual.ct_eq(&expected).into()
}

pub fn dummy_hash() -> String {
    let mut raw = [0u8; 18];
    rand::thread_rng().fill_bytes(&mut raw);
    hash_password(&STANDARD.encode(raw)).unwrap_or_else(|_| {
        // Fallback still uses a valid-length secret so timing equalisation can run.
        hash_password("dummy-password-xx").expect("dummy hash")
    })
}
