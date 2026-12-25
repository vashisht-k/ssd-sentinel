//! Pure-Rust CRC-32 (IEEE 802.3) and CRC-32C (Castagnoli) checksum utilities.
//! Used for GPT header/partition-array validation (IEEE) and Btrfs superblock/node validation (Castagnoli).

const IEEE_POLY_REV: u32 = 0xEDB8_8320;
const CASTAGNOLI_POLY_REV: u32 = 0x82F6_3B78;

const fn build_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const IEEE_TABLE: [u32; 256] = build_table(IEEE_POLY_REV);
const CRC32C_TABLE: [u32; 256] = build_table(CASTAGNOLI_POLY_REV);

/// Computes IEEE 802.3 CRC-32 (standard polynomial `0xEDB88320`, initial `0xFFFFFFFF`, xorout `0xFFFFFFFF`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ IEEE_TABLE[idx];
    }
    !crc
}

/// Computes Castagnoli CRC-32C (polynomial `0x82F63B78`, initial `0xFFFFFFFF`, xorout `0xFFFFFFFF`).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_ieee_and_crc32c_match_standard_vectors() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32c(b""), 0x0000_0000);
    }
}
