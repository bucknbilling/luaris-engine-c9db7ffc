//! Lossless bit coding of the existing physical word-token stream.
use crate::payload_pack::{huffman_codes, huffman_lengths};

pub(super) struct Plan {
    pub bytes: Vec<u8>,
    pub offsets: Vec<usize>,
    pub bits: Vec<usize>,
    pub tokens: [u8; 256],
    pub integers: [u8; 32],
}

fn integer(raw: &[u8], at: &mut usize, wide: bool) -> Option<u32> {
    let (mut value, mut shift) = (0, 0);
    loop {
        let byte = *raw.get(*at)?;
        *at += 1;
        if shift > 28 || (shift == 28 && byte > if wide {15} else {7}) {
            return None;
        }
        value |= u32::from(byte & 127) << shift;
        if byte < 128 {
            if shift>0 && byte==0 {return None;}
            return Some(value);
        }
        shift += 7;
    }
}

fn events(raw: &[u8], wide: bool, mut visit: impl FnMut(bool, u32)) -> Option<()> {
    let mut at = 0;
    while at < raw.len() {
        let words = integer(raw, &mut at, wide)?;
        visit(true, words);
        if wide {continue;}
        for _ in 0..words {
            let token = *raw.get(at)?;
            at += 1;
            visit(false, u32::from(token));
            if token >= 253 {
                visit(true, integer(raw, &mut at, false)?);
            }
        }
    }
    Some(())
}

pub(super) fn plan(raw: &[u8], offsets: &[usize]) -> Option<Plan> {
    plan_stream(raw,offsets,false)
}

// Grouped transport uses unsigned LEB128; tokens carries its width-only book.
pub(super) fn integer_plan(raw: &[u8], offsets: &[usize]) -> Option<Plan> {
    plan_stream(raw,offsets,true)
}

fn plan_stream(raw: &[u8], offsets: &[usize], wide: bool) -> Option<Plan> {
    if offsets.first()!=Some(&0) || offsets.last()!=Some(&raw.len())
        || offsets.windows(2).any(|range|range[0]>=range[1]) {return None;}
    let (mut tokens, mut integers) = ([0u64; 256], [0u64; 256]);
    if wide {tokens[0]=1;tokens[1]=1;}
    events(raw, wide, |is_integer, value| {
        if is_integer {
            integers[(32 - value.leading_zeros()) as usize] += 1;
        } else {
            tokens[value as usize] += 1;
        }
    })?;
    for frequency in [&mut tokens, &mut integers] {
        if frequency.iter().filter(|&&n| n > 0).count() == 1 {
            let index = frequency.iter().position(|&n| n == 0)?;
            frequency[index] = 1;
        }
    }
    let tokens = huffman_lengths(&tokens)?;
    let widths = huffman_lengths(&integers)?;
    let token_codes = huffman_codes(&tokens);
    let integer_codes = huffman_codes(&widths);
    let mut bytes = Vec::new();
    let mut packed_offsets = Vec::with_capacity(offsets.len());
    let mut bit_counts = Vec::with_capacity(offsets.len().saturating_sub(1));
    for range in offsets.windows(2) {
        packed_offsets.push(bytes.len());
        let (mut buffer, mut bits, mut count) = (0u64, 0u32, 0usize);
        let mut put = |value: u32, width: u8| {
            buffer = (buffer << width) | u64::from(value);
            bits += u32::from(width);
            count += usize::from(width);
            while bits >= 8 {
                bits -= 8;
                bytes.push((buffer >> bits) as u8);
            }
            buffer &= (1u64 << bits) - 1;
        };
        events(raw.get(range[0]..range[1])?, wide, |is_integer, value| {
            if is_integer {
                let width = (32 - value.leading_zeros()) as usize;
                put(integer_codes[width], widths[width]);
                if width > 1 {
                    put(value - (1u32 << (width - 1)), (width - 1) as u8);
                }
            } else {
                put(token_codes[value as usize], tokens[value as usize]);
            }
        })?;
        if bits != 0 {
            bytes.push((buffer << (8 - bits)) as u8);
        }
        bit_counts.push(count);
    }
    packed_offsets.push(bytes.len());
    let mut integers = [0u8; 32];
    if !wide {integers.copy_from_slice(&widths[..32]);}
    Some(Plan {
        bytes,
        offsets: packed_offsets,
        bits: bit_counts,
        tokens:if wide {widths}else{tokens},
        integers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Reader<'a> {
        bytes: &'a [u8],
        bit: usize,
    }
    impl Reader<'_> {
        fn take(&mut self, width: usize) -> u32 {
            let mut value = 0;
            for _ in 0..width {
                value = value * 2 + u32::from((self.bytes[self.bit / 8] >> (7 - self.bit % 8)) & 1);
                self.bit += 1;
            }
            value
        }
        fn symbol(&mut self, lengths: &[u8; 256]) -> u32 {
            let codes = huffman_codes(lengths);
            let mut code = 0;
            for width in 1..=24 {
                code = code * 2 + self.take(1);
                if let Some(symbol) = (0..256).find(|&i| lengths[i] == width && codes[i] == code) {
                    return symbol as u32;
                }
            }
            panic!("invalid code");
        }
    }
    #[test]
    fn bit_stream_roundtrips_every_integer_width_and_page_padding() {
        let mut raw = Vec::new();
        let mut offsets = vec![0];
        let put = |mut value: u32, bytes: &mut Vec<u8>| {
            while value >= 128 {
                bytes.push((value as u8 & 127) | 128);
                value >>= 7;
            }
            bytes.push(value as u8);
        };
        for shift in 0..31 {
            put(32, &mut raw);
            for width in 0..32 {
                raw.push(255);
                let value = if width == 0 {
                    0
                } else {
                    (1u32 << (width - 1)) | ((1u32 << (width - 1)) - 1).saturating_sub(shift)
                };
                put(value.min(2147483646), &mut raw);
            }
            offsets.push(raw.len());
        }
        let packed = plan(&raw, &offsets).unwrap();
        let mut widths = [0; 256];
        widths[..32].copy_from_slice(&packed.integers);
        for page in 0..offsets.len() - 1 {
            let mut reader = Reader {
                bytes: &packed.bytes[packed.offsets[page]..packed.offsets[page + 1]],
                bit: 0,
            };
            events(
                &raw[offsets[page]..offsets[page + 1]],
                false,
                |is_integer, expected| {
                    let got = if is_integer {
                        let width = reader.symbol(&widths) as usize;
                        if width == 0 {
                            0
                        } else {
                            (1u32 << (width - 1)) + reader.take(width - 1)
                        }
                    } else {
                        reader.symbol(&packed.tokens)
                    };
                    assert_eq!(got, expected);
                    },
            )
            .unwrap();
            assert_eq!(reader.bit, packed.bits[page]);
            while reader.bit < reader.bytes.len() * 8 {
                assert_eq!(reader.take(1), 0);
            }
        }
    }
    #[test]
    fn rejects_truncated_and_overflowing_physical_streams() {
        assert!(plan(&[128], &[0, 1]).is_none());
        assert!(plan(&[1, 255, 255, 255, 255, 255, 8], &[0, 7]).is_none());
        let p = plan(&[1, 255, 128, 1, 1, 0], &[0, 4, 6]).unwrap();
        assert_eq!(p.offsets.len(), 3);
        assert_eq!(p.bits.len(), 2);
        assert!(p.bits.iter().all(|&n| n > 0));
    }

    #[test]
    fn grouped_integers_preserve_all_u32_widths_and_independent_page_padding() {
        let mut raw=Vec::new();let mut offsets=vec![0];let mut expected=Vec::new();
        for page in 0..33 {
            let mut values=vec![0,1,u32::MAX,1<<31];
            for width in 1..=32 {
                let high=1u32<<(width-1);
                values.push(high);values.push(high|(high-1).saturating_sub(page));
            }
            for &value in &values {super::super::compact::varint(value,&mut raw);}
            offsets.push(raw.len());expected.push(values);
        }
        let packed=integer_plan(&raw,&offsets).unwrap();
        for (page,values) in expected.iter().enumerate() {
            let mut reader=Reader {bytes:&packed.bytes[packed.offsets[page]..packed.offsets[page+1]],bit:0};
            for &value in values {
                let width=reader.symbol(&packed.tokens)as usize;
                assert!(width<=32);
                let actual=if width==0 {0}else{(1u32<<(width-1))+reader.take(width-1)};
                assert_eq!(actual,value);
            }
            assert_eq!(reader.bit,packed.bits[page]);
            while reader.bit<reader.bytes.len()*8 {assert_eq!(reader.take(1),0);}
        }
        for bytes in [vec![128],vec![128,0],vec![255,255,255,255,16],vec![128,128,128,128,128,0]] {
            assert!(integer_plan(&bytes,&[0,bytes.len()]).is_none());
        }
        assert!(integer_plan(&[1,2],&[0,2,1]).is_none());
        assert!(integer_plan(&[1,2],&[0,0,2]).is_none());
    }

    #[test]
    fn one_global_width_book_avoids_small_page_compression_resets() {
        let mut raw=Vec::new();let mut offsets=vec![0];let mut lzma=0;
        for page in 0..128u32 {
            let start=raw.len();
            for i in 0..96u32 {
                let value=match i%8 {0|1|2=>0,3=>1,4=>7,5=>page+128,6=>i*17,_=>i*page+65536};
                super::super::compact::varint(value,&mut raw);
            }
            let encoded=crate::lzma::compress(&raw[start..]).unwrap();
            lzma+=(encoded.len()+4).div_ceil(4)*5;
            offsets.push(raw.len());
        }
        let packed=integer_plan(&raw,&offsets).unwrap();
        let framed=packed.offsets.windows(2).map(|r|(r[1]-r[0]).div_ceil(4)*5).sum::<usize>()+320;
        println!("GROUPED_WIDTH_BYTES raw={} lzma_framed={lzma} width_framed={framed}",raw.len());
        assert!(framed<lzma,"a global width model must save actual framed bytes on small pages");
    }
}
