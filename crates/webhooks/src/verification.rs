use crate::{SignatureError, TimestampedError, verify_github, verify_hex, verify_timestamped};

fn any_ascii<const N: usize>(buf: &mut [u8; N]) -> &str {
    for b in buf.iter_mut() {
        *b = kani::any();
        kani::assume(b.is_ascii());
    }
    let len: usize = kani::any();
    kani::assume(len <= N);
    std::str::from_utf8(&buf[..len]).unwrap()
}

#[kani::proof]
#[kani::unwind(5)]
fn verify_hex_rejects_empty_secret_for_any_input() {
    let body: [u8; 4] = kani::any();
    let mut sig = [0u8; 4];
    let sig = any_ascii(&mut sig);
    assert!(matches!(
        verify_hex(&[], &body, sig),
        Err(SignatureError::EmptySecret)
    ));
}

#[kani::proof]
#[kani::unwind(5)]
fn verify_github_rejects_empty_secret_for_any_input() {
    let body: [u8; 4] = kani::any();
    let mut header = [0u8; 4];
    let header = any_ascii(&mut header);
    assert!(matches!(
        verify_github(&[], &body, header),
        Err(SignatureError::EmptySecret)
    ));
}

#[kani::proof]
#[kani::unwind(5)]
fn verify_timestamped_rejects_empty_secret_for_any_input() {
    let body: [u8; 4] = kani::any();
    let mut ts = [0u8; 4];
    let ts = any_ascii(&mut ts);
    let mut sig = [0u8; 4];
    let sig = any_ascii(&mut sig);
    let now: i64 = kani::any();
    let skew: i64 = kani::any();
    assert!(matches!(
        verify_timestamped(&[], &body, ts, sig, now, skew),
        Err(TimestampedError::Signature(SignatureError::EmptySecret))
    ));
}
