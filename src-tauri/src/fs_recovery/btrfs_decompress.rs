//! Pure-Rust, bounds-checked Btrfs compressed extent decompressors (`zlib`, `LZO1X`, `zstd`).
//!
//! Zero `unsafe` code. Every output path enforces `max_out` to prevent decompression bombs from
//! corrupted or adversarial disk images.

use flate2::read::ZlibDecoder;
use std::io::Read;

/// Decompresses a Btrfs zlib-compressed extent (`compression == 1`).
pub fn decompress_zlib(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("Empty zlib extent payload.".into());
    }
    let decoder = ZlibDecoder::new(input);
    let mut out = Vec::new();
    let cap = (max_out as u64).saturating_add(1);
    decoder
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("Btrfs zlib decompression failed: {e}"))?;
    if out.len() > max_out {
        out.truncate(max_out);
    }
    Ok(out)
}

/// Decompresses a single LZO1X-1 block into `out` (appending up to `max_out` total bytes).
fn decompress_lzo1x_block(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<(), String> {
    if src.is_empty() {
        return Err("Empty LZO1X segment.".into());
    }
    let mut ip = 0usize;
    let copy_lit =
        |src: &[u8], ip: &mut usize, out: &mut Vec<u8>, count: usize| -> Result<(), String> {
            let end = ip
                .checked_add(count)
                .ok_or("LZO literal length overflow.")?;
            if end > src.len() {
                return Err("LZO literal runs past input end.".into());
            }
            if out.len().saturating_add(count) > max_out {
                return Err("LZO output exceeds extent ram_bytes limit.".into());
            }
            out.extend_from_slice(&src[*ip..end]);
            *ip = end;
            Ok(())
        };
    let copy_match = |out: &mut Vec<u8>, dist: usize, count: usize| -> Result<(), String> {
        if dist == 0 || dist > out.len() {
            return Err(format!(
                "LZO invalid match distance {dist} (len {}).",
                out.len()
            ));
        }
        if out.len().saturating_add(count) > max_out {
            return Err("LZO match exceeds extent ram_bytes limit.".into());
        }
        for _ in 0..count {
            let b = out[out.len() - dist];
            out.push(b);
        }
        Ok(())
    };
    let read_ext_len = |src: &[u8], ip: &mut usize, base: usize| -> Result<usize, String> {
        let mut extra = 0usize;
        while *ip < src.len() && src[*ip] == 0 {
            extra = extra.checked_add(255).ok_or("LZO length overflow.")?;
            if extra > max_out {
                return Err("LZO run length exceeds maximum output size.".into());
            }
            *ip += 1;
        }
        if *ip >= src.len() {
            return Err("Unexpected end of LZO extended length.".into());
        }
        let val = usize::from(src[*ip]);
        *ip += 1;
        base.checked_add(extra)
            .and_then(|v| v.checked_add(val))
            .ok_or_else(|| "LZO extended length overflow.".into())
    };

    let mut t = usize::from(src[ip]);
    ip += 1;
    let mut state = 0usize;
    let mut skip_first_literal = false;

    if t > 17 {
        let count = t - 17;
        copy_lit(src, &mut ip, out, count)?;
        state = count.min(4);
        if ip >= src.len() {
            return Ok(());
        }
        t = usize::from(src[ip]);
        ip += 1;
        skip_first_literal = true;
    }

    loop {
        if !skip_first_literal && state == 0 && t < 16 {
            let count = if t == 0 {
                read_ext_len(src, &mut ip, 15)? + 3
            } else {
                t + 3
            };
            copy_lit(src, &mut ip, out, count)?;
            state = 4;
            if ip >= src.len() {
                return Err("Unexpected end of LZO stream after literal run.".into());
            }
            t = usize::from(src[ip]);
            ip += 1;
        }
        skip_first_literal = false;

        let (m_len, m_dist) = if t >= 64 {
            if ip >= src.len() {
                return Err("Unexpected end of LZO stream in M2 match.".into());
            }
            let next = usize::from(src[ip]);
            ip += 1;
            let len = (t >> 5) - 1 + 2;
            let dist = 1 + ((t >> 2) & 7) + (next << 3);
            (len, dist)
        } else if t >= 32 {
            let mut len = t & 31;
            if len == 0 {
                len = read_ext_len(src, &mut ip, 31)?;
            }
            if ip + 2 > src.len() {
                return Err("Unexpected end of LZO stream in M3 match.".into());
            }
            let d0 = usize::from(src[ip]);
            let d1 = usize::from(src[ip + 1]);
            ip += 2;
            let dist = 1 + (d0 >> 2) + (d1 << 6);
            (len + 2, dist)
        } else if t >= 16 {
            let mut dist = (t & 8) << 11;
            let mut len = t & 7;
            if len == 0 {
                len = read_ext_len(src, &mut ip, 7)?;
            }
            if ip + 2 > src.len() {
                return Err("Unexpected end of LZO stream in M4 match.".into());
            }
            let d0 = usize::from(src[ip]);
            let d1 = usize::from(src[ip + 1]);
            ip += 2;
            dist += (d0 >> 2) + (d1 << 6);
            if dist == 0 {
                return Ok(()); // EOF marker
            }
            (len + 2, dist + 0x4000)
        } else if state == 0 {
            // Should have been handled above, guard against malformed input.
            return Err("Invalid LZO1X opcode in state 0.".into());
        } else {
            if ip >= src.len() {
                return Err("Unexpected end of LZO stream in M1 match.".into());
            }
            let next = usize::from(src[ip]);
            ip += 1;
            let (len, dist) = if state == 4 {
                (3, 2049 + (t >> 2) + (next << 2))
            } else {
                (2, 1 + (t >> 2) + (next << 2))
            };
            (len, dist)
        };

        copy_match(out, m_dist, m_len)?;

        // Trailing literal count encoded in the low 2 bits of the previous token (d0 for M3/M4, t for M1/M2).
        let trail = if t >= 64 {
            t & 3
        } else if t >= 16 {
            usize::from(src[ip - 2]) & 3
        } else {
            t & 3
        };
        if trail == 0 {
            state = 0;
        } else {
            copy_lit(src, &mut ip, out, trail)?;
            state = trail;
        }
        if ip >= src.len() {
            return Ok(());
        }
        t = usize::from(src[ip]);
        ip += 1;
    }
}

/// Decompresses a Btrfs LZO-framed extent (`compression == 2`).
///
/// Format: 4-byte LE total compressed byte length, followed by segments prefixed with 4-byte LE
/// segment length. If fewer than 4 bytes remain in the current `sectorsize` page, the next segment
/// starts at the beginning of the next page.
pub fn decompress_btrfs_lzo(
    input: &[u8],
    sectorsize: usize,
    max_out: usize,
) -> Result<Vec<u8>, String> {
    if input.len() < 8 {
        return Err("Truncated Btrfs LZO extent header.".into());
    }
    let page = sectorsize.clamp(4096, 65536);
    let total_len = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let limit = total_len.min(input.len());
    if limit < 8 {
        return Err("Invalid Btrfs LZO total length.".into());
    }
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(max_out.min(65536));
    while pos + 4 <= limit && out.len() < max_out {
        let rem_in_page = page - (pos % page);
        if rem_in_page < 4 {
            pos = pos.saturating_add(rem_in_page);
            continue;
        }
        let seg_len =
            u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                as usize;
        pos += 4;
        if seg_len == 0 {
            break;
        }
        if pos.saturating_add(seg_len) > input.len() {
            return Err("Truncated Btrfs LZO segment payload.".into());
        }
        decompress_lzo1x_block(&input[pos..pos + seg_len], &mut out, max_out)?;
        pos += seg_len;
        if pos >= limit {
            break;
        }
    }
    Ok(out)
}

// ---------- Pure-Rust RFC 8878 Zstandard Decoder ----------

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_BASE: u32 = 0x184D_2A50;
const ZSTD_MAX_BLOCK_SIZE: usize = 128 * 1024;

const LL_DEFAULT_NORM: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const ML_DEFAULT_NORM: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_DEFAULT_NORM: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

/// Forward LSB-first bit reader (used for FSE table headers).
struct BitReaderFwd<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReaderFwd<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }
    fn read_bits(&mut self, n: u8) -> u32 {
        let mut val = 0u32;
        for i in 0..n {
            let byte_idx = self.bit_pos / 8;
            if byte_idx >= self.data.len() {
                break;
            }
            let bit = (self.data[byte_idx] >> (self.bit_pos % 8)) & 1;
            val |= u32::from(bit) << i;
            self.bit_pos += 1;
        }
        val
    }
    fn bytes_consumed(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }
}

/// Reverse MSB-first bit reader with sentinel bit (used for Zstd sequences & Huffman streams).
struct BitReaderRev<'a> {
    data: &'a [u8],
    bit_pos: usize, // bit offset from LSB of byte 0 up to the next unread bit (exclusive)
}

impl<'a> BitReaderRev<'a> {
    fn new(data: &'a [u8]) -> Result<Self, String> {
        if data.is_empty() {
            return Err("Empty Zstd reverse bitstream.".into());
        }
        let last = *data.last().unwrap();
        if last == 0 {
            return Err("Invalid Zstd bitstream: missing sentinel bit.".into());
        }
        let highest = 7 - last.leading_zeros() as usize;
        let bit_pos = (data.len() - 1) * 8 + highest;
        Ok(Self { data, bit_pos })
    }
    fn read_bits(&mut self, n: u8) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        if n as usize > self.bit_pos {
            return Err("Truncated Zstd reverse bitstream.".into());
        }
        self.bit_pos -= n as usize;
        let mut val = 0u32;
        for i in 0..n {
            let pos = self.bit_pos + i as usize;
            let bit = (self.data[pos / 8] >> (pos % 8)) & 1;
            val |= u32::from(bit) << i;
        }
        Ok(val)
    }
    fn read_bits_zero_pad(&mut self, n: u8) -> u32 {
        if n == 0 {
            return 0;
        }
        let avail = self.bit_pos.min(n as usize);
        let shift = n as usize - avail;
        self.bit_pos -= avail;
        let mut val = 0u32;
        for i in 0..avail {
            let pos = self.bit_pos + i;
            let bit = (self.data[pos / 8] >> (pos % 8)) & 1;
            val |= u32::from(bit) << (i + shift);
        }
        val
    }
    fn bits_left(&self) -> isize {
        self.bit_pos as isize
    }
}

#[derive(Clone, Debug)]
struct FseEntry {
    symbol: u8,
    num_bits: u8,
    base: u16,
}

#[derive(Clone, Debug)]
struct FseTable {
    acc_log: u8,
    entries: Vec<FseEntry>,
}

impl FseTable {
    fn from_norm(norm: &[i16], acc_log: u8) -> Result<Self, String> {
        if acc_log > 15 {
            return Err("Invalid FSE accuracy log.".into());
        }
        let size = 1usize << acc_log;
        let mut syms = vec![0u8; size];
        let mut high = size;
        let mut pos = 0usize;
        let step = (size >> 1) + (size >> 3) + 3;
        let mask = size - 1;
        let mut symbol_next = vec![0u16; norm.len()];
        for (sym, &freq) in norm.iter().enumerate() {
            if freq == -1 {
                high = high.checked_sub(1).ok_or("FSE table overflow.")?;
                syms[high] = sym as u8;
                symbol_next[sym] = 1;
            } else if freq > 0 {
                symbol_next[sym] = freq as u16;
            }
        }
        for (sym, &freq) in norm.iter().enumerate() {
            if freq <= 0 {
                continue;
            }
            for _ in 0..freq {
                syms[pos] = sym as u8;
                pos = (pos + step) & mask;
                while pos >= high {
                    pos = (pos + step) & mask;
                }
            }
        }
        if pos != 0 {
            return Err("Corrupt FSE probability distribution (sum mismatch).".into());
        }
        let mut entries = Vec::with_capacity(size);
        for &sym in &syms {
            let next_state = symbol_next[usize::from(sym)];
            symbol_next[usize::from(sym)] = next_state.saturating_add(1);
            let nb_bits = if next_state == 0 {
                acc_log
            } else {
                acc_log.saturating_sub((15 - next_state.leading_zeros()) as u8)
            };
            let base = (u32::from(next_state) << nb_bits).saturating_sub(size as u32) as u16;
            entries.push(FseEntry {
                symbol: sym,
                num_bits: nb_bits,
                base,
            });
        }
        Ok(Self { acc_log, entries })
    }

    fn from_rle(sym: u8) -> Self {
        Self {
            acc_log: 0,
            entries: vec![FseEntry {
                symbol: sym,
                num_bits: 0,
                base: 0,
            }],
        }
    }

    fn decode_table(
        data: &[u8],
        max_acc_log: u8,
        max_symbols: usize,
    ) -> Result<(Self, usize), String> {
        if data.is_empty() {
            return Err("Truncated FSE table header.".into());
        }
        let mut br = BitReaderFwd::new(data);
        let acc_log = (br.read_bits(4) as u8) + 5;
        if acc_log > max_acc_log {
            return Err(format!(
                "FSE accuracy log {acc_log} exceeds limit {max_acc_log}."
            ));
        }
        let table_size = 1i32 << acc_log;
        let mut remaining = table_size + 1;
        let mut threshold = table_size;
        let mut bit_count = acc_log + 1;
        let mut norm = Vec::with_capacity(max_symbols);
        let mut previous_zero = false;
        while remaining > 1 && norm.len() < max_symbols {
            if previous_zero {
                let mut repeat = br.read_bits(2) as usize;
                let mut total_zero = repeat;
                while repeat == 3 {
                    repeat = br.read_bits(2) as usize;
                    total_zero = total_zero.saturating_add(repeat);
                }
                for _ in 0..total_zero {
                    if norm.len() < max_symbols {
                        norm.push(0);
                    }
                }
            }
            if norm.len() >= max_symbols {
                break;
            }
            let max_val = 2 * threshold - 1 - remaining;
            let low_bits = br.read_bits(bit_count - 1) as i32;
            let val = if low_bits < max_val {
                low_bits
            } else {
                let extra = br.read_bits(1) as i32;
                let raw = low_bits + (extra << (bit_count - 1));
                if raw >= threshold {
                    raw - max_val
                } else {
                    raw
                }
            };
            let prob = (val - 1) as i16;
            norm.push(prob);
            remaining -= if prob < 0 { -prob } else { prob } as i32;
            previous_zero = prob == 0;
            while remaining < threshold && bit_count > 1 {
                bit_count -= 1;
                threshold >>= 1;
            }
        }
        if remaining != 1 {
            return Err("Invalid FSE table probabilities (did not sum to table size).".into());
        }
        let consumed = br.bytes_consumed().min(data.len());
        let table = Self::from_norm(&norm, acc_log)?;
        Ok((table, consumed))
    }
}

#[derive(Clone, Debug)]
struct HuffTable {
    max_bits: u8,
    syms: Vec<u8>,
    lens: Vec<u8>,
}

impl HuffTable {
    fn from_weights(weights: &[u8]) -> Result<Self, String> {
        let mut weight_sum = 0u32;
        let mut max_w = 0u8;
        for &w in weights {
            if w > 11 {
                return Err("Invalid Zstd Huffman weight > 11.".into());
            }
            if w > 0 {
                weight_sum += 1u32 << (w - 1);
                max_w = max_w.max(w);
            }
        }
        if weight_sum == 0 {
            return Err("Empty Zstd Huffman weights.".into());
        }
        let max_bits = (32 - weight_sum.leading_zeros()) as u8;
        let table_size = 1u32 << max_bits;
        let left = table_size
            .checked_sub(weight_sum)
            .ok_or("Zstd Huffman weight sum overflow.")?;
        if left == 0 || !left.is_power_of_two() {
            return Err("Invalid Zstd Huffman last implicit weight.".into());
        }
        let last_w = left.trailing_zeros() as u8 + 1;
        let max_bits_final = max_bits.max(last_w);
        let mut full = weights.to_vec();
        full.push(last_w);

        let mut rank_count = [0usize; 13];
        for &w in &full {
            rank_count[usize::from(w)] += 1;
        }
        let tsize = 1usize << max_bits_final;
        let mut rank_start = [0usize; 13];
        let mut cur = 0usize;
        for w in 1..=12 {
            rank_start[w] = cur;
            cur += rank_count[w] * (1usize << (w - 1));
        }
        if cur != tsize {
            return Err("Zstd Huffman table construction size mismatch.".into());
        }
        let mut syms = vec![0u8; tsize];
        let mut lens = vec![0u8; tsize];
        for (sym, &w) in full.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let len = max_bits_final + 1 - w;
            let span = 1usize << (w - 1);
            let start = rank_start[usize::from(w)];
            for i in 0..span {
                syms[start + i] = sym as u8;
                lens[start + i] = len;
            }
            rank_start[usize::from(w)] += span;
        }
        Ok(Self {
            max_bits: max_bits_final,
            syms,
            lens,
        })
    }

    fn decode_header(data: &[u8]) -> Result<(Self, usize), String> {
        if data.is_empty() {
            return Err("Truncated Zstd Huffman header.".into());
        }
        let header = data[0];
        if header >= 128 {
            let num_weights = usize::from(header - 127);
            let nbytes = num_weights.div_ceil(2);
            if 1 + nbytes > data.len() {
                return Err("Truncated direct Zstd Huffman weights.".into());
            }
            let mut weights = Vec::with_capacity(num_weights);
            for i in 0..num_weights {
                let b = data[1 + i / 2];
                let w = if i % 2 == 0 { b >> 4 } else { b & 0x0f };
                weights.push(w);
            }
            Ok((Self::from_weights(&weights)?, 1 + nbytes))
        } else {
            let comp_len = usize::from(header);
            if 1 + comp_len > data.len() {
                return Err("Truncated FSE-compressed Zstd Huffman weights.".into());
            }
            let stream = &data[1..1 + comp_len];
            let (fse, hdr_len) = FseTable::decode_table(stream, 6, 12)?;
            if hdr_len >= stream.len() {
                return Err("Empty FSE weight stream.".into());
            }
            let mut br = BitReaderRev::new(&stream[hdr_len..])?;
            let mut state1 = br.read_bits(fse.acc_log)? as usize;
            let mut state2 = br.read_bits(fse.acc_log)? as usize;
            let mut weights = Vec::new();
            let step = |state: &mut usize, br: &mut BitReaderRev<'_>| -> (u8, bool) {
                let e = &fse.entries[*state];
                let sym = e.symbol;
                if br.bits_left() < e.num_bits as isize {
                    return (sym, true);
                }
                let bits = br.read_bits(e.num_bits).unwrap_or(0) as usize;
                *state = e.base as usize + bits;
                (sym, false)
            };
            while weights.len() < 255 {
                let (w1, done1) = step(&mut state1, &mut br);
                weights.push(w1);
                if done1 {
                    weights.push(fse.entries[state2].symbol);
                    break;
                }
                let (w2, done2) = step(&mut state2, &mut br);
                weights.push(w2);
                if done2 {
                    weights.push(fse.entries[state1].symbol);
                    break;
                }
            }
            Ok((Self::from_weights(&weights)?, 1 + comp_len))
        }
    }

    fn decode_stream(
        &self,
        data: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let mut br = BitReaderRev::new(data)?;
        let mut state = br.read_bits_zero_pad(self.max_bits) as usize;
        for _ in 0..expected_len {
            let sym = self.syms[state];
            let len = self.lens[state];
            out.push(sym);
            state = ((state << len) & ((1usize << self.max_bits) - 1))
                | br.read_bits_zero_pad(len) as usize;
        }
        Ok(())
    }
}

struct ZstdState {
    huff: Option<HuffTable>,
    ll_table: Option<FseTable>,
    of_table: Option<FseTable>,
    ml_table: Option<FseTable>,
    rep_offsets: [u32; 3],
}

impl Default for ZstdState {
    fn default() -> Self {
        Self {
            huff: None,
            ll_table: None,
            of_table: None,
            ml_table: None,
            rep_offsets: [1, 4, 8],
        }
    }
}

fn decode_literals(
    block: &[u8],
    state: &mut ZstdState,
    literals: &mut Vec<u8>,
) -> Result<usize, String> {
    if block.is_empty() {
        return Err("Truncated Zstd literals section.".into());
    }
    let b0 = block[0];
    let lit_type = b0 & 3;
    let size_fmt = (b0 >> 2) & 3;
    literals.clear();

    match lit_type {
        0 | 1 => {
            // Raw (0) or RLE (1)
            let (regen_size, hdr_len) = match size_fmt {
                0 | 2 => (usize::from(b0 >> 3), 1),
                1 => {
                    if block.len() < 2 {
                        return Err("Truncated Zstd raw/RLE literal header.".into());
                    }
                    (
                        ((usize::from(b0) | (usize::from(block[1]) << 8)) >> 4) & 0xfff,
                        2,
                    )
                }
                _ => {
                    if block.len() < 3 {
                        return Err("Truncated Zstd 3-byte literal header.".into());
                    }
                    (
                        ((usize::from(b0)
                            | (usize::from(block[1]) << 8)
                            | (usize::from(block[2]) << 16))
                            >> 4)
                            & 0xfffff,
                        3,
                    )
                }
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE {
                return Err("Zstd literal size exceeds block limit.".into());
            }
            if lit_type == 0 {
                if hdr_len + regen_size > block.len() {
                    return Err("Truncated Zstd raw literals.".into());
                }
                literals.extend_from_slice(&block[hdr_len..hdr_len + regen_size]);
                Ok(hdr_len + regen_size)
            } else {
                if hdr_len >= block.len() {
                    return Err("Truncated Zstd RLE literal byte.".into());
                }
                literals.resize(regen_size, block[hdr_len]);
                Ok(hdr_len + 1)
            }
        }
        2 | 3 => {
            let (four_streams, regen_size, comp_size, hdr_len) = match size_fmt {
                0 | 1 => {
                    if block.len() < 3 {
                        return Err("Truncated Zstd compressed literal header.".into());
                    }
                    let v = usize::from(b0)
                        | (usize::from(block[1]) << 8)
                        | (usize::from(block[2]) << 16);
                    (size_fmt == 1, (v >> 4) & 0x3ff, (v >> 14) & 0x3ff, 3)
                }
                2 => {
                    if block.len() < 4 {
                        return Err("Truncated Zstd compressed literal header (4B).".into());
                    }
                    let v = usize::from(b0)
                        | (usize::from(block[1]) << 8)
                        | (usize::from(block[2]) << 16)
                        | (usize::from(block[3]) << 24);
                    (true, (v >> 4) & 0x3fff, (v >> 18) & 0x3fff, 4)
                }
                _ => {
                    if block.len() < 5 {
                        return Err("Truncated Zstd compressed literal header (5B).".into());
                    }
                    let v = u64::from(b0)
                        | (u64::from(block[1]) << 8)
                        | (u64::from(block[2]) << 16)
                        | (u64::from(block[3]) << 24)
                        | (u64::from(block[4]) << 32);
                    (
                        true,
                        ((v >> 4) & 0x3ffff) as usize,
                        ((v >> 22) & 0x3ffff) as usize,
                        5,
                    )
                }
            };
            if regen_size > ZSTD_MAX_BLOCK_SIZE || hdr_len + comp_size > block.len() {
                return Err("Invalid Zstd compressed literal sizes.".into());
            }
            let payload = &block[hdr_len..hdr_len + comp_size];
            let (huff, stream_off) = if lit_type == 2 {
                let (h, used) = HuffTable::decode_header(payload)?;
                state.huff = Some(h.clone());
                (h, used)
            } else {
                let h = state
                    .huff
                    .clone()
                    .ok_or("Zstd treeless literals require a previous Huffman table.")?;
                (h, 0)
            };
            let streams = &payload[stream_off..];
            literals.reserve(regen_size);
            if !four_streams {
                huff.decode_stream(streams, regen_size, literals)?;
            } else {
                if streams.len() < 6 {
                    return Err("Truncated Zstd 4-stream jump table.".into());
                }
                let s1_len = usize::from(u16::from_le_bytes([streams[0], streams[1]]));
                let s2_len = usize::from(u16::from_le_bytes([streams[2], streams[3]]));
                let s3_len = usize::from(u16::from_le_bytes([streams[4], streams[5]]));
                let rest = &streams[6..];
                if s1_len + s2_len + s3_len > rest.len() {
                    return Err("Zstd 4-stream jump table exceeds literal payload.".into());
                }
                let quarter = regen_size.div_ceil(4);
                let last_len = regen_size.saturating_sub(quarter * 3);
                huff.decode_stream(&rest[..s1_len], quarter, literals)?;
                huff.decode_stream(&rest[s1_len..s1_len + s2_len], quarter, literals)?;
                huff.decode_stream(
                    &rest[s1_len + s2_len..s1_len + s2_len + s3_len],
                    quarter,
                    literals,
                )?;
                huff.decode_stream(&rest[s1_len + s2_len + s3_len..], last_len, literals)?;
            }
            Ok(hdr_len + comp_size)
        }
        _ => unreachable!(),
    }
}

fn select_fse_table(
    mode: u8,
    data: &[u8],
    prev: &mut Option<FseTable>,
    default_norm: &[i16],
    default_acc: u8,
    max_acc: u8,
    max_syms: usize,
) -> Result<(FseTable, usize), String> {
    match mode {
        0 => {
            let t = FseTable::from_norm(default_norm, default_acc)?;
            *prev = Some(t.clone());
            Ok((t, 0))
        }
        1 => {
            if data.is_empty() {
                return Err("Truncated FSE RLE symbol byte.".into());
            }
            let t = FseTable::from_rle(data[0]);
            *prev = Some(t.clone());
            Ok((t, 1))
        }
        2 => {
            let (t, used) = FseTable::decode_table(data, max_acc, max_syms)?;
            *prev = Some(t.clone());
            Ok((t, used))
        }
        _ => {
            let t = prev
                .clone()
                .ok_or("Zstd repeat FSE mode used before any table was defined.")?;
            Ok((t, 0))
        }
    }
}

fn decode_compressed_block(
    block: &[u8],
    state: &mut ZstdState,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), String> {
    let mut literals = Vec::new();
    let lit_used = decode_literals(block, state, &mut literals)?;
    let seq_sec = &block[lit_used..];
    if seq_sec.is_empty() {
        return Err("Missing Zstd sequences section.".into());
    }
    let mut pos = 0usize;
    let b0 = usize::from(seq_sec[pos]);
    pos += 1;
    let num_seqs = if b0 == 0 {
        0usize
    } else if b0 < 128 {
        b0
    } else if b0 < 255 {
        if pos >= seq_sec.len() {
            return Err("Truncated Zstd sequence count.".into());
        }
        let b1 = usize::from(seq_sec[pos]);
        pos += 1;
        ((b0 - 128) << 8) + b1
    } else {
        if pos + 2 > seq_sec.len() {
            return Err("Truncated Zstd 3-byte sequence count.".into());
        }
        let v = usize::from(u16::from_le_bytes([seq_sec[pos], seq_sec[pos + 1]]));
        pos += 2;
        v + 0x7f00
    };

    if num_seqs == 0 {
        if out.len().saturating_add(literals.len()) > max_out {
            return Err("Zstd output exceeds max_out limit.".into());
        }
        out.extend_from_slice(&literals);
        return Ok(());
    }
    if pos >= seq_sec.len() {
        return Err("Missing Zstd sequence symbol compression modes.".into());
    }
    let modes = seq_sec[pos];
    pos += 1;
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    let (ll_t, used) = select_fse_table(
        ll_mode,
        &seq_sec[pos..],
        &mut state.ll_table,
        &LL_DEFAULT_NORM,
        6,
        9,
        36,
    )?;
    pos += used;
    let (of_t, used) = select_fse_table(
        of_mode,
        &seq_sec[pos..],
        &mut state.of_table,
        &OF_DEFAULT_NORM,
        5,
        8,
        32,
    )?;
    pos += used;
    let (ml_t, used) = select_fse_table(
        ml_mode,
        &seq_sec[pos..],
        &mut state.ml_table,
        &ML_DEFAULT_NORM,
        6,
        9,
        53,
    )?;
    pos += used;

    let mut br = BitReaderRev::new(&seq_sec[pos..])?;
    let mut ll_state = br.read_bits(ll_t.acc_log)? as usize;
    let mut of_state = br.read_bits(of_t.acc_log)? as usize;
    let mut ml_state = br.read_bits(ml_t.acc_log)? as usize;
    let mut lit_pos = 0usize;

    for seq_idx in 0..num_seqs {
        let ll_entry = &ll_t.entries[ll_state];
        let of_entry = &of_t.entries[of_state];
        let ml_entry = &ml_t.entries[ml_state];

        let of_code = usize::from(of_entry.symbol);
        let ml_code = usize::from(ml_entry.symbol);
        let ll_code = usize::from(ll_entry.symbol);
        if ll_code >= LL_BASE.len() || ml_code >= ML_BASE.len() || of_code > 31 {
            return Err("Invalid Zstd sequence code.".into());
        }

        // Order per RFC 8878 §3.1.1.3.2: Offset, Match_Length, Literal_Length.
        let of_extra = br.read_bits(of_code as u8)?;
        let raw_offset = (1u32 << of_code) + of_extra;
        let ml = (ML_BASE[ml_code] + br.read_bits(ML_BITS[ml_code])?) as usize;
        let ll = (LL_BASE[ll_code] + br.read_bits(LL_BITS[ll_code])?) as usize;

        let offset = if raw_offset > 3 {
            let off = raw_offset - 3;
            state.rep_offsets = [off, state.rep_offsets[0], state.rep_offsets[1]];
            off as usize
        } else {
            let idx = (raw_offset - 1) as usize;
            let off = if ll == 0 {
                if idx == 2 {
                    state.rep_offsets[0]
                        .checked_sub(1)
                        .filter(|&v| v > 0)
                        .ok_or("Invalid Zstd repeat offset 0.")?
                } else {
                    state.rep_offsets[idx + 1]
                }
            } else {
                state.rep_offsets[idx]
            };
            if idx == 0 && ll > 0 {
                // unchanged
            } else if (idx == 1 && ll > 0) || (idx == 0 && ll == 0) {
                state.rep_offsets = [off, state.rep_offsets[0], state.rep_offsets[2]];
            } else {
                state.rep_offsets = [off, state.rep_offsets[0], state.rep_offsets[1]];
            }
            off as usize
        };

        if lit_pos + ll > literals.len() {
            return Err("Zstd sequence literal copy exceeds literals buffer.".into());
        }
        if out.len().saturating_add(ll).saturating_add(ml) > max_out {
            return Err("Zstd sequence output exceeds max_out limit.".into());
        }
        out.extend_from_slice(&literals[lit_pos..lit_pos + ll]);
        lit_pos += ll;
        if offset == 0 || offset > out.len() {
            return Err(format!(
                "Zstd invalid match offset {offset} (len {}).",
                out.len()
            ));
        }
        for _ in 0..ml {
            let b = out[out.len() - offset];
            out.push(b);
        }

        if seq_idx + 1 < num_seqs {
            ll_state = ll_entry.base as usize + br.read_bits(ll_entry.num_bits)? as usize;
            ml_state = ml_entry.base as usize + br.read_bits(ml_entry.num_bits)? as usize;
            of_state = of_entry.base as usize + br.read_bits(of_entry.num_bits)? as usize;
        }
    }

    if lit_pos < literals.len() {
        let rem = literals.len() - lit_pos;
        if out.len().saturating_add(rem) > max_out {
            return Err("Zstd trailing literals exceed max_out limit.".into());
        }
        out.extend_from_slice(&literals[lit_pos..]);
    }
    Ok(())
}

/// Decompresses an RFC 8878 Zstandard frame payload (`compression == 3`).
pub fn decompress_zstd(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(max_out.min(65536));
    while pos + 4 <= input.len() {
        let magic =
            u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
        pos += 4;
        if (ZSTD_SKIPPABLE_BASE..=ZSTD_SKIPPABLE_BASE + 15).contains(&magic) {
            if pos + 4 > input.len() {
                return Err("Truncated Zstd skippable frame.".into());
            }
            let skip =
                u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                    as usize;
            pos = pos
                .checked_add(4 + skip)
                .filter(|&p| p <= input.len())
                .ok_or("Zstd skippable frame runs past input.")?;
            continue;
        }
        if magic != ZSTD_MAGIC {
            return Err(format!("Invalid Zstd frame magic: 0x{magic:08x}"));
        }
        if pos >= input.len() {
            return Err("Truncated Zstd frame header descriptor.".into());
        }
        let fhd = input[pos];
        pos += 1;
        let single_seg = (fhd & 0x20) != 0;
        let content_checksum = (fhd & 0x04) != 0;
        let dict_id_flag = fhd & 0x03;
        let fcs_flag = (fhd >> 6) & 0x03;
        if !single_seg {
            pos += 1; // Window_Descriptor
        }
        pos += match dict_id_flag {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        pos += match (fcs_flag, single_seg) {
            (0, true) => 1,
            (0, false) => 0,
            (1, _) => 2,
            (2, _) => 4,
            _ => 8,
        };
        if pos > input.len() {
            return Err("Truncated Zstd frame header.".into());
        }
        let mut zstate = ZstdState::default();
        loop {
            if pos + 3 > input.len() {
                return Err("Truncated Zstd block header.".into());
            }
            let bh = u32::from(input[pos])
                | (u32::from(input[pos + 1]) << 8)
                | (u32::from(input[pos + 2]) << 16);
            pos += 3;
            let last_block = (bh & 1) != 0;
            let block_type = (bh >> 1) & 3;
            let block_size = (bh >> 3) as usize;
            match block_type {
                0 => {
                    // Raw block
                    if pos + block_size > input.len() {
                        return Err("Truncated Zstd raw block.".into());
                    }
                    if out.len().saturating_add(block_size) > max_out {
                        return Err("Zstd raw block exceeds max_out limit.".into());
                    }
                    out.extend_from_slice(&input[pos..pos + block_size]);
                    pos += block_size;
                }
                1 => {
                    // RLE block
                    if pos >= input.len() {
                        return Err("Truncated Zstd RLE block.".into());
                    }
                    let b = input[pos];
                    pos += 1;
                    if out.len().saturating_add(block_size) > max_out {
                        return Err("Zstd RLE block exceeds max_out limit.".into());
                    }
                    out.resize(out.len() + block_size, b);
                }
                2 => {
                    // Compressed block
                    if pos + block_size > input.len() {
                        return Err("Truncated Zstd compressed block.".into());
                    }
                    decode_compressed_block(
                        &input[pos..pos + block_size],
                        &mut zstate,
                        &mut out,
                        max_out,
                    )?;
                    pos += block_size;
                }
                _ => return Err("Reserved Zstd block type encountered.".into()),
            }
            if last_block {
                break;
            }
        }
        if content_checksum {
            let _ = pos.saturating_add(4).min(input.len());
        }
        break;
    }
    Ok(out)
}

/// Dispatches Btrfs extent decompression (`0` none, `1` zlib, `2` lzo, `3` zstd).
pub fn decompress_btrfs_extent(
    compression: u8,
    raw: &[u8],
    sectorsize: usize,
    ram_bytes: usize,
) -> Result<Vec<u8>, String> {
    let cap = ram_bytes.clamp(1, 128 * 1024 * 1024);
    match compression {
        0 => Ok(raw[..raw.len().min(cap)].to_vec()),
        1 => decompress_zlib(raw, cap),
        2 => decompress_btrfs_lzo(raw, sectorsize, cap),
        3 => decompress_zstd(raw, cap),
        other => Err(format!(
            "Unsupported Btrfs compression algorithm id: {other}"
        )),
    }
}
