use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SESSION_COOKIE: &str = "nexo_session";
pub const MIN_PASSWORD_LEN: usize = 12;
pub const LOGIN_FAIL_LIMIT: u32 = 5;
pub const LOGIN_FAIL_WINDOW_SECS: u64 = 900;

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt_bytes = generate_bytes::<16>()?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| anyhow::anyhow!("salt encoding failed: {e}"))?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn generate_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("rng failed: {e}"))?;
    Ok(buf)
}

pub fn new_session_token() -> anyhow::Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(generate_bytes::<32>()?))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn parse_cookie(header: &str, name: &str) -> Option<String> {
    for part in header.split(';') {
        let part = part.trim();
        if let Some((key, value)) = part.split_once('=')
            && key.trim() == name
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

pub fn session_cookie(value: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}{secure_flag}"
    )
}

struct FailureWindow {
    count: u32,
    window_start: Instant,
}

pub struct LoginLimiter {
    inner: Mutex<HashMap<String, FailureWindow>>,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_limited(&self, key: &str) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(LOGIN_FAIL_WINDOW_SECS);
        let map = self.inner.lock().unwrap();
        map.get(key).is_some_and(|f| {
            now.duration_since(f.window_start) < window && f.count >= LOGIN_FAIL_LIMIT
        })
    }

    pub fn record_failure(&self, key: &str) {
        let now = Instant::now();
        let window = Duration::from_secs(LOGIN_FAIL_WINDOW_SECS);
        let mut map = self.inner.lock().unwrap();
        let entry = map.entry(key.to_string()).or_insert(FailureWindow {
            count: 0,
            window_start: now,
        });
        if now.duration_since(entry.window_start) >= window {
            entry.count = 0;
            entry.window_start = now;
        }
        entry.count = entry.count.saturating_add(1);
        if map.len() > 4096 {
            map.retain(|_, f| now.duration_since(f.window_start) < window);
        }
    }

    pub fn clear(&self, key: &str) {
        self.inner.lock().unwrap().remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_roundtrip() {
        let hash = hash_password("una-clave-muy-larga").unwrap();
        assert!(verify_password("una-clave-muy-larga", &hash));
        assert!(!verify_password("otra-clave-muy-larga", &hash));
        assert!(!verify_password("x", "not-a-hash"));
    }

    #[test]
    fn cookie_parsing_and_generation() {
        let cookie = session_cookie("abc123", 3600, true);
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
        assert_eq!(
            parse_cookie("foo=bar; nexo_session=abc123; z=1", SESSION_COOKIE).as_deref(),
            Some("abc123")
        );
        assert_eq!(parse_cookie("foo=bar", SESSION_COOKIE), None);
    }

    #[test]
    fn login_limiter_blocks_after_limit() {
        let limiter = LoginLimiter::new();
        let key = "admin:127.0.0.1";
        for _ in 0..LOGIN_FAIL_LIMIT {
            assert!(!limiter.is_limited(key));
            limiter.record_failure(key);
        }
        assert!(limiter.is_limited(key));
        limiter.clear(key);
        assert!(!limiter.is_limited(key));
    }
}
