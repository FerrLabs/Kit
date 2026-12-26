use crate::{SignatureError, verify_optional_signature, verify_signature};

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
fn verify_signature_rejects_empty_secret_for_any_input() {
    let body: [u8; 4] = kani::any();
    let mut header = [0u8; 4];
    let header = any_ascii(&mut header);
    let now: i64 = kani::any();
    let tolerance: i64 = kani::any();
    assert!(matches!(
        verify_signature(&body, header, &[], now, tolerance),
        Err(SignatureError::EmptySecret)
    ));
}

#[kani::proof]
#[kani::unwind(5)]
fn verify_optional_signature_rejects_empty_secret_for_any_input() {
    let body: [u8; 4] = kani::any();
    let mut header = [0u8; 4];
    let header = any_ascii(&mut header);
    let present: bool = kani::any();
    let header = if present { Some(header) } else { None };
    let now: i64 = kani::any();
    let tolerance: i64 = kani::any();
    assert!(matches!(
        verify_optional_signature(&body, header, &[], now, tolerance),
        Err(SignatureError::EmptySecret)
    ));
}
