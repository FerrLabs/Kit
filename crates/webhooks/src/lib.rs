#![forbid(unsafe_code)]
//! Inbound webhook verification primitives.
//!
//! Two concerns: verifying that a payload was signed with a shared secret
//! (HMAC-SHA256, constant-time comparison) and ensuring a redelivered event is
//! processed at most once ([`DeliveryStore`]).

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Why a signature failed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// The shared secret was empty, which would make the signature forgeable.
    EmptySecret,
    /// The header was not in a recognised format.
    MalformedHeader,
    /// The signature did not match the computed HMAC.
    Mismatch,
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySecret => f.write_str("empty signing secret"),
            Self::MalformedHeader => f.write_str("malformed signature header"),
            Self::Mismatch => f.write_str("signature mismatch"),
        }
    }
}

impl std::error::Error for SignatureError {}

fn compute(secret: &[u8], body: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    mac.finalize().into_bytes().into()
}

fn reject_empty_secret(secret: &[u8]) -> Result<(), SignatureError> {
    if secret.is_empty() {
        Err(SignatureError::EmptySecret)
    } else {
        Ok(())
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Verify a raw hex-encoded HMAC-SHA256 signature against `body`.
///
/// The comparison is constant-time to avoid leaking the secret via timing.
pub fn verify_hex(secret: &[u8], body: &[u8], signature_hex: &str) -> Result<(), SignatureError> {
    reject_empty_secret(secret)?;
    let provided =
        hex::decode(signature_hex.trim()).map_err(|_| SignatureError::MalformedHeader)?;
    let expected = compute(secret, body);
    if ct_eq(&expected, &provided) {
        Ok(())
    } else {
        Err(SignatureError::Mismatch)
    }
}

/// Verify a GitHub-style `sha256=<hex>` signature header against `body`.
pub fn verify_github(secret: &[u8], body: &[u8], header: &str) -> Result<(), SignatureError> {
    reject_empty_secret(secret)?;
    let hex_part = header
        .trim()
        .strip_prefix("sha256=")
        .ok_or(SignatureError::MalformedHeader)?;
    verify_hex(secret, body, hex_part)
}

/// Produce the GitHub-style signature header value for a body. Useful in tests
/// and for outbound signing.
#[must_use]
pub fn sign_github(secret: &[u8], body: &[u8]) -> String {
    format!("sha256={}", hex::encode(compute(secret, body)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampedError {
    MalformedTimestamp,
    Stale,
    Signature(SignatureError),
}

impl std::fmt::Display for TimestampedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedTimestamp => f.write_str("malformed timestamp header"),
            Self::Stale => f.write_str("timestamp outside the accepted window"),
            Self::Signature(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for TimestampedError {}

fn timestamped_input(timestamp: i64, body: &[u8]) -> Vec<u8> {
    let mut input = format!("{timestamp}.").into_bytes();
    input.extend_from_slice(body);
    input
}

#[must_use]
pub fn sign_timestamped(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    sign_github(secret, &timestamped_input(timestamp, body))
}

pub fn verify_timestamped(
    secret: &[u8],
    body: &[u8],
    timestamp_header: &str,
    signature_header: &str,
    now: i64,
    max_skew_secs: i64,
) -> Result<Vec<u8>, TimestampedError> {
    reject_empty_secret(secret).map_err(TimestampedError::Signature)?;
    let timestamp: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| TimestampedError::MalformedTimestamp)?;
    if now.abs_diff(timestamp) > max_skew_secs.unsigned_abs() {
        return Err(TimestampedError::Stale);
    }
    verify_github(
        secret,
        &timestamped_input(timestamp, body),
        signature_header,
    )
    .map_err(TimestampedError::Signature)?;
    let hex_part = signature_header.trim().trim_start_matches("sha256=");
    hex::decode(hex_part).map_err(|_| TimestampedError::Signature(SignatureError::MalformedHeader))
}

/// Tracks which webhook deliveries have already been processed so redeliveries
/// are dropped.
pub trait DeliveryStore: Send + Sync {
    /// Whether `delivery_id` has already been recorded.
    fn seen(&self, delivery_id: &str) -> bool;

    /// Record `delivery_id`. Returns `true` if it was newly inserted, `false`
    /// if it was already present.
    fn record(&self, delivery_id: &str) -> bool;
}

const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const DEFAULT_MAX_ENTRIES: usize = 100_000;

#[derive(Default)]
struct Entries {
    recorded_at: HashMap<String, Instant>,
    order: VecDeque<String>,
}

impl Entries {
    fn pop_oldest(&mut self) -> Option<Instant> {
        let id = self.order.pop_front()?;
        self.recorded_at.remove(&id)
    }

    fn purge_expired(&mut self, now: Instant, ttl: Duration) {
        while let Some(at) = self
            .order
            .front()
            .and_then(|id| self.recorded_at.get(id).copied())
        {
            if now.saturating_duration_since(at) < ttl {
                break;
            }
            self.pop_oldest();
        }
    }
}

/// In-memory [`DeliveryStore`] bounded by a TTL and a maximum number of
/// entries. Expired entries are purged on `record`, and when the capacity is
/// reached the oldest entry is evicted. Suitable for tests and single-process
/// deployments; swap for a shared store across replicas.
pub struct InMemoryDeliveryStore {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<Entries>,
}

impl Default for InMemoryDeliveryStore {
    fn default() -> Self {
        Self::with_limits(DEFAULT_TTL, DEFAULT_MAX_ENTRIES)
    }
}

impl InMemoryDeliveryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: Mutex::new(Entries::default()),
        }
    }

    fn seen_at(&self, delivery_id: &str, now: Instant) -> bool {
        self.lock()
            .recorded_at
            .get(delivery_id)
            .is_some_and(|at| now.saturating_duration_since(*at) < self.ttl)
    }

    fn record_at(&self, delivery_id: &str, now: Instant) -> bool {
        let mut entries = self.lock();
        entries.purge_expired(now, self.ttl);
        if entries.recorded_at.contains_key(delivery_id) {
            return false;
        }
        if entries.recorded_at.len() >= self.max_entries {
            entries.pop_oldest();
        }
        entries.recorded_at.insert(delivery_id.to_owned(), now);
        entries.order.push_back(delivery_id.to_owned());
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl DeliveryStore for InMemoryDeliveryStore {
    fn seen(&self, delivery_id: &str) -> bool {
        self.seen_at(delivery_id, Instant::now())
    }

    fn record(&self, delivery_id: &str) -> bool {
        self.record_at(delivery_id, Instant::now())
    }
}

#[cfg(kani)]
mod verification;

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"it's a secret to everybody";
    const BODY: &[u8] = b"Hello, World!";

    const CENTRAL_SECRET: &[u8] = b"central-shared-secret";
    const CENTRAL_BODY: &[u8] = br#"{"op":"replace_user"}"#;
    const CENTRAL_TS: i64 = 1_760_000_000;
    const CENTRAL_SIGNATURE: &str =
        "sha256=8786315dfd6797d7aef24b58bab8cef65b58099552efe96316e94a689821014a";

    #[test]
    fn timestamped_signing_matches_an_independent_hmac_of_ts_dot_body() {
        assert_eq!(
            sign_timestamped(CENTRAL_SECRET, CENTRAL_TS, CENTRAL_BODY),
            CENTRAL_SIGNATURE
        );
    }

    #[test]
    fn timestamped_verification_returns_the_signature_bytes() {
        let signature = verify_timestamped(
            CENTRAL_SECRET,
            CENTRAL_BODY,
            "1760000000",
            CENTRAL_SIGNATURE,
            CENTRAL_TS + 30,
            60,
        )
        .unwrap();
        assert_eq!(
            hex::encode(signature),
            CENTRAL_SIGNATURE.trim_start_matches("sha256=")
        );
    }

    #[test]
    fn timestamped_verification_refuses_a_stale_or_future_timestamp() {
        for now in [CENTRAL_TS + 61, CENTRAL_TS - 61] {
            assert_eq!(
                verify_timestamped(
                    CENTRAL_SECRET,
                    CENTRAL_BODY,
                    "1760000000",
                    CENTRAL_SIGNATURE,
                    now,
                    60
                ),
                Err(TimestampedError::Stale)
            );
        }
    }

    #[test]
    fn a_replayed_body_with_a_fresh_timestamp_header_does_not_verify() {
        assert_eq!(
            verify_timestamped(
                CENTRAL_SECRET,
                CENTRAL_BODY,
                "1760000050",
                CENTRAL_SIGNATURE,
                CENTRAL_TS + 50,
                60
            ),
            Err(TimestampedError::Signature(SignatureError::Mismatch))
        );
    }

    #[test]
    fn timestamped_verification_refuses_a_malformed_timestamp() {
        assert_eq!(
            verify_timestamped(
                CENTRAL_SECRET,
                CENTRAL_BODY,
                "yesterday",
                CENTRAL_SIGNATURE,
                CENTRAL_TS,
                60
            ),
            Err(TimestampedError::MalformedTimestamp)
        );
    }

    #[test]
    fn github_round_trip_verifies() {
        let header = sign_github(SECRET, BODY);
        assert!(verify_github(SECRET, BODY, &header).is_ok());
    }

    #[test]
    fn tampered_body_fails() {
        let header = sign_github(SECRET, BODY);
        assert_eq!(
            verify_github(SECRET, b"Hello, world!", &header),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn wrong_secret_fails() {
        let header = sign_github(SECRET, BODY);
        assert_eq!(
            verify_github(b"other", BODY, &header),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn malformed_header_rejected() {
        assert_eq!(
            verify_github(SECRET, BODY, "sha1=deadbeef"),
            Err(SignatureError::MalformedHeader)
        );
        assert_eq!(
            verify_hex(SECRET, BODY, "nothex"),
            Err(SignatureError::MalformedHeader)
        );
    }

    #[test]
    fn raw_hex_format_verifies() {
        let header = sign_github(SECRET, BODY);
        let raw = header.strip_prefix("sha256=").unwrap();
        assert!(verify_hex(SECRET, BODY, raw).is_ok());
    }

    #[test]
    fn ct_eq_handles_length_mismatch() {
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(ct_eq(b"abc", b"abc"));
    }

    #[test]
    fn idempotency_dedups_repeated_delivery() {
        let store = InMemoryDeliveryStore::new();
        assert!(!store.seen("d-1"));
        assert!(store.record("d-1"));
        assert!(store.seen("d-1"));
        assert!(!store.record("d-1"));
    }

    #[test]
    fn empty_secret_is_rejected_by_every_verifier() {
        let forged = sign_github(b"", BODY);
        let raw = forged.strip_prefix("sha256=").unwrap();
        assert_eq!(verify_hex(b"", BODY, raw), Err(SignatureError::EmptySecret));
        assert_eq!(
            verify_github(b"", BODY, &forged),
            Err(SignatureError::EmptySecret)
        );
        let timestamped = sign_timestamped(b"", CENTRAL_TS, BODY);
        assert_eq!(
            verify_timestamped(b"", BODY, "1760000000", &timestamped, CENTRAL_TS, 60),
            Err(TimestampedError::Signature(SignatureError::EmptySecret))
        );
    }

    #[test]
    fn empty_secret_is_rejected_before_any_parsing() {
        assert_eq!(
            verify_hex(b"", BODY, "nothex"),
            Err(SignatureError::EmptySecret)
        );
        assert_eq!(
            verify_github(b"", BODY, "garbage"),
            Err(SignatureError::EmptySecret)
        );
        assert_eq!(
            verify_timestamped(b"", BODY, "yesterday", "garbage", CENTRAL_TS, 60),
            Err(TimestampedError::Signature(SignatureError::EmptySecret))
        );
        assert_eq!(
            verify_timestamped(b"", BODY, "1", "garbage", CENTRAL_TS, 60),
            Err(TimestampedError::Signature(SignatureError::EmptySecret))
        );
    }

    #[test]
    fn non_empty_secret_still_verifies() {
        let header = sign_github(b"k", BODY);
        assert!(verify_github(b"k", BODY, &header).is_ok());
    }

    const TTL: Duration = Duration::from_secs(60);

    #[test]
    fn live_duplicate_is_refused_and_accepted_again_after_expiry() {
        let store = InMemoryDeliveryStore::with_limits(TTL, 10);
        let t0 = Instant::now();
        assert!(store.record_at("d-1", t0));
        let just_before_expiry = t0 + Duration::from_secs(59);
        assert!(!store.record_at("d-1", just_before_expiry));
        assert!(store.seen_at("d-1", just_before_expiry));
        assert!(!store.seen_at("d-1", t0 + TTL));
        assert!(store.record_at("d-1", t0 + TTL));
    }

    #[test]
    fn expired_entries_are_purged_on_record() {
        let store = InMemoryDeliveryStore::with_limits(TTL, 10);
        let t0 = Instant::now();
        for id in ["a", "b", "c"] {
            assert!(store.record_at(id, t0));
        }
        assert!(store.record_at("d", t0 + TTL));
        assert_eq!(store.lock().recorded_at.len(), 1);
        assert_eq!(store.lock().order.len(), 1);
    }

    #[test]
    fn oldest_entry_is_evicted_when_capacity_is_reached() {
        let store = InMemoryDeliveryStore::with_limits(TTL, 2);
        let t0 = Instant::now();
        assert!(store.record_at("a", t0));
        assert!(store.record_at("b", t0 + Duration::from_secs(1)));
        assert!(store.record_at("c", t0 + Duration::from_secs(2)));
        let now = t0 + Duration::from_secs(3);
        assert!(!store.seen_at("a", now));
        assert!(store.seen_at("b", now));
        assert!(store.seen_at("c", now));
        assert_eq!(store.lock().recorded_at.len(), 2);
        assert!(store.record_at("a", now));
        assert!(!store.seen_at("b", now));
    }

    #[test]
    fn store_never_exceeds_its_capacity() {
        let store = InMemoryDeliveryStore::with_limits(TTL, 3);
        let t0 = Instant::now();
        for i in 0..50 {
            store.record_at(&format!("d-{i}"), t0);
        }
        let entries = store.lock();
        assert_eq!(entries.recorded_at.len(), 3);
        assert_eq!(entries.order.len(), 3);
    }

    #[test]
    fn zero_capacity_is_clamped_to_one() {
        let store = InMemoryDeliveryStore::with_limits(TTL, 0);
        let t0 = Instant::now();
        assert!(store.record_at("a", t0));
        assert!(!store.record_at("a", t0));
    }

    #[test]
    fn concurrent_record_of_the_same_id_succeeds_exactly_once() {
        let store = InMemoryDeliveryStore::new();
        let wins = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| store.record("same")))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|won| *won)
                .count()
        });
        assert_eq!(wins, 1);
    }
}
