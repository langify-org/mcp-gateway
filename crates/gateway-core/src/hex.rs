//! Pure lowercase hexadecimal encoding and ASCII hex-nibble decoding helpers
//! shared across workspace crates.

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Encodes `bytes` as a lowercase ASCII hexadecimal string (`2 * bytes.len()` bytes).
#[must_use]
pub fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(LOWER_HEX[usize::from(b >> 4)] as char);
        out.push(LOWER_HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Decodes a single ASCII hexadecimal digit (`0-9`, `a-f`, `A-F`) into its nibble value (`0..=15`).
#[inline]
#[must_use]
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encode_lower_formats_empty_and_all_byte_values() {
        assert_eq!(hex_encode_lower(&[]), "");
        assert_eq!(
            hex_encode_lower(&[0x00, 0x09, 0x0a, 0x0f, 0x10, 0xab, 0xcd, 0xef, 0xff]),
            "00090a0f10abcdefff"
        );

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let encoded = hex_encode_lower(&all_bytes);
        assert_eq!(encoded.len(), 512);
        let raw = encoded.as_bytes();
        for (idx, &orig) in all_bytes.iter().enumerate() {
            let hi = hex_nibble(raw[idx * 2]).expect("high hex digit");
            let lo = hex_nibble(raw[idx * 2 + 1]).expect("low hex digit");
            assert_eq!((hi << 4) | lo, orig);
        }
    }

    #[test]
    fn hex_nibble_decodes_ascii_hex_and_rejects_everything_else() {
        for b in 0u8..=255 {
            let expected = match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            assert_eq!(hex_nibble(b), expected, "byte 0x{b:02x}");
        }
    }
}
