use std::io::{Read, copy, sink};

use anyhow::{Context, Result, ensure};
use flate2::bufread::ZlibDecoder;

const OBJECT_LIMIT: u64 = 32 * 1024 * 1024;
const EXPANDED_LIMIT: u64 = 256 * 1024 * 1024;

fn size(mut first: u8, mut shift: u32, mut value: u64, input: &mut impl Read) -> Result<u64> {
    while first & 0x80 != 0 {
        ensure!(shift < 32, "Git object size exceeds acquisition limit");
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        first = byte[0];
        value |= u64::from(first & 0x7f) << shift;
        shift += 7;
    }
    ensure!(
        value <= OBJECT_LIMIT,
        "Git object exceeds acquisition limit"
    );
    Ok(value)
}

pub(super) fn check_limits(mut bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() >= 32 && &bytes[..8] == b"PACK\0\0\0\x02",
        "invalid Git pack header"
    );
    let objects = u32::from_be_bytes(bytes[8..12].try_into()?);
    ensure!(
        (1..=100_000).contains(&objects),
        "Git pack object count exceeds acquisition limit"
    );
    bytes = &bytes[12..bytes.len() - 20];
    let mut expanded = 0;
    for _ in 0..objects {
        let (&first, rest) = bytes.split_first().context("truncated Git object")?;
        bytes = rest;
        let declared = size(first, 4, u64::from(first & 15), &mut bytes)?;
        let kind = (first >> 4) & 7;
        ensure!(
            matches!(kind, 1..=4 | 7),
            "unsupported Git packed object type"
        );
        if kind == 7 {
            bytes = bytes.get(20..).context("missing Git delta base")?;
        }
        let mut decoder = ZlibDecoder::new(bytes);
        let mut input = (&mut decoder).take(declared + 1);
        let mut consumed = 0;
        if kind == 7 {
            let before = input.limit();
            for i in 0..2 {
                let mut byte = [0];
                input.read_exact(&mut byte)?;
                let object_size = size(byte[0], 7, u64::from(byte[0] & 127), &mut input)?;
                if i == 1 {
                    expanded += object_size;
                }
            }
            consumed = before - input.limit();
        }
        expanded += declared;
        ensure!(
            expanded <= EXPANDED_LIMIT,
            "Git pack expands beyond acquisition limit"
        );
        ensure!(
            consumed + copy(&mut input, &mut sink())? == declared,
            "invalid expanded Git object size"
        );
        bytes = &bytes[decoder.total_in() as usize..];
    }
    ensure!(bytes.is_empty(), "unexpected bytes after Git pack objects");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    fn single_object(header: &[u8], content: &[u8]) -> Result<Vec<u8>> {
        let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
        pack.extend_from_slice(header);
        let mut encoder = ZlibEncoder::new(pack, Compression::default());
        encoder.write_all(content)?;
        let mut pack = encoder.finish()?;
        pack.extend_from_slice(&[0; 20]);
        Ok(pack)
    }

    #[test]
    fn bounds_encoded_blobs_and_delta_results_before_indexing() -> Result<()> {
        check_limits(&single_object(&[0x33], b"abc")?)?;
        assert!(check_limits(&single_object(&[0x32], b"abc")?).is_err());
        assert!(check_limits(&single_object(&[0xb0, 0x80, 0x80, 0x80, 0x02], b"")?).is_err());
        let mut header = vec![0x76];
        header.extend_from_slice(&[0; 20]);
        assert!(check_limits(&single_object(&header, &[0, 0x80, 0x80, 0x80, 0x80, 1])?).is_err());
        Ok(())
    }
}
