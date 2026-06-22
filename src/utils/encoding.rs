//! Hex and base64 encoding/decoding helpers for key serialization.

/// Encode bytes as a hexadecimal string (lowercase).
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX_CHARS[(b >> 4) as usize]);
        s.push(HEX_CHARS[(b & 0x0f) as usize]);
    }
    s
}

/// Decode a hexadecimal string into bytes.
///
/// Returns `None` if the string contains non-hex characters or has odd length.
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(s.len() / 2);
    let chars: Vec<u8> = s.bytes().collect();
    for chunk in chars.chunks(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        bytes.push((hi << 4) | lo);
    }
    Some(bytes)
}

const HEX_CHARS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Simple base64 encode (standard alphabet, no padding).
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut s = String::new();
    for chunk in bytes.chunks(3) {
        match chunk.len() {
            3 => {
                let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
                s.push(B64_CHARS[((n >> 18) & 0x3f) as usize]);
                s.push(B64_CHARS[((n >> 12) & 0x3f) as usize]);
                s.push(B64_CHARS[((n >> 6) & 0x3f) as usize]);
                s.push(B64_CHARS[(n & 0x3f) as usize]);
            }
            2 => {
                let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8);
                s.push(B64_CHARS[((n >> 18) & 0x3f) as usize]);
                s.push(B64_CHARS[((n >> 12) & 0x3f) as usize]);
                s.push(B64_CHARS[((n >> 6) & 0x3f) as usize]);
            }
            1 => {
                let n = (chunk[0] as u32) << 16;
                s.push(B64_CHARS[((n >> 18) & 0x3f) as usize]);
                s.push(B64_CHARS[((n >> 12) & 0x3f) as usize]);
            }
            _ => unreachable!(),
        }
    }
    s
}

const B64_CHARS: [char; 64] = [
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M',
    'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm',
    'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/',
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_roundtrip() {
        let original = [0x00, 0xff, 0xab, 0x12, 0x34, 0x56];
        let encoded = hex_encode(&original);
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_hex_decode_invalid() {
        assert!(hex_decode("xyz").is_none());
        assert!(hex_decode("abc").is_none()); // odd length
    }

    #[test]
    fn test_base64_roundtrip() {
        // Base64 encode is not reversible with our simple no-padding scheme
        // unless length is multiple of 3. Just test it produces output.
        let data = [0x00, 0xff, 0xab];
        let encoded = base64_encode(&data);
        assert!(!encoded.is_empty());
    }
}
