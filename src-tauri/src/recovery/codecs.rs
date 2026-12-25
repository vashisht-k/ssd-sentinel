use super::types::WINDOWS_EPOCH_OFFSET_100NS;
use chrono::{TimeZone, Utc};

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub(super) fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("Kurtarma verisi uzunluğu geçersiz.".into());
    }
    if !hex.is_ascii() {
        return Err("Kurtarma verisi çözümlenemedi.".to_owned());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[i..i + 2], 16)
            .map_err(|_| "Kurtarma verisi çözümlenemedi.".to_owned())?;
        out.push(byte);
    }
    Ok(out)
}

pub(super) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn filetime_to_rfc3339(ft: i64) -> Option<String> {
    if ft <= WINDOWS_EPOCH_OFFSET_100NS {
        return None;
    }
    let secs = (ft - WINDOWS_EPOCH_OFFSET_100NS) / 10_000_000;
    Utc.timestamp_opt(secs, 0)
        .single()
        .map(|dt| dt.to_rfc3339())
}

pub(super) fn decode_utf16le(bytes: &[u8]) -> String {
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_rejects_non_ascii_without_panic_and_roundtrips_valid_hex() {
        let sample = b"\x00\x7f\x80\xffhello";
        let encoded = encode_hex(sample);
        assert_eq!(decode_hex(&encoded).unwrap(), sample);
        assert!(decode_hex("ağb").is_err());
        assert!(decode_hex("ğğ").is_err());
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zzzz").is_err());
    }
}
