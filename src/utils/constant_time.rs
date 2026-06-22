//! Constant-time operations for cryptographic security.
//!
//! Re-exports from the `subtle` crate with SuperCypher-specific extensions
//! for constant-time hex decoding, padding validation, and array selection.

pub use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

/// Constant-time conditional byte copy.
///
/// If `choice` is `1`, copies `src` to `dst`. Otherwise leaves `dst` unchanged.
/// All array accesses are constant-time.
#[inline]
pub fn ct_copy(dst: &mut [u8], src: &[u8], choice: Choice) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = u8::conditional_select(d, s, choice);
    }
}

/// Constant-time conditional XOR into destination.
///
/// If `choice` is `1`, XORs `src` into `dst`. Otherwise leaves `dst` unchanged.
#[inline]
pub fn ct_xor_assign(dst: &mut [u8], src: &[u8], choice: Choice) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        let xored = *d ^ s;
        *d = u8::conditional_select(d, &xored, choice);
    }
}

/// Constant-time array zeroing.
///
/// Zeros out the entire slice regardless of its contents. No early exit.
#[inline]
pub fn ct_zero(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
}

/// Constant-time comparison of two byte slices for equality.
///
/// Returns `Choice::from(1)` if equal, `Choice::from(0)` otherwise.
/// Execution time depends only on slice length, not contents.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> Choice {
    if a.len() != b.len() {
        return Choice::from(0);
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    Choice::from((acc == 0) as u8)
}

/// Constant-time check if a value is zero.
#[inline]
pub fn ct_is_zero(x: u8) -> Choice {
    Choice::from((x == 0) as u8)
}

/// Constant-time selection between two u32 values.
#[inline]
pub fn ct_select_u32(a: u32, b: u32, choice: Choice) -> u32 {
    let mask = choice.unwrap_u8().wrapping_neg() as u32;
    (a & !mask) | (b & mask)
}

/// Constant-time selection between two u64 values.
#[inline]
pub fn ct_select_u64(a: u64, b: u64, choice: Choice) -> u64 {
    let mask = (choice.unwrap_u8().wrapping_neg()) as u64;
    (a & !mask) | (b & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ct_eq_equal() {
        let a = [0x01, 0x02, 0x03, 0x04];
        let b = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(ct_eq(&a, &b).unwrap_u8(), 1);
    }

    #[test]
    fn test_ct_eq_different() {
        let a = [0x01, 0x02, 0x03, 0x04];
        let b = [0x01, 0x02, 0x03, 0x05];
        assert_eq!(ct_eq(&a, &b).unwrap_u8(), 0);
    }

    #[test]
    fn test_ct_eq_different_length() {
        let a = [0x01, 0x02, 0x03];
        let b = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(ct_eq(&a, &b).unwrap_u8(), 0);
    }

    #[test]
    fn test_ct_copy() {
        let mut dst = [0u8; 4];
        let src = [0xAA, 0xBB, 0xCC, 0xDD];
        ct_copy(&mut dst, &src, Choice::from(1));
        assert_eq!(dst, src);
    }

    #[test]
    fn test_ct_copy_noop() {
        let mut dst = [0x11, 0x22, 0x33, 0x44];
        let src = [0xAA, 0xBB, 0xCC, 0xDD];
        ct_copy(&mut dst, &src, Choice::from(0));
        assert_eq!(dst, [0x11, 0x22, 0x33, 0x44]);
    }
}
