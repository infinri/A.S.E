use std::borrow::Cow;
use std::io::Write;

use anyhow::{Context, Result, ensure};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};

const MAGIC: &[u8] = b"\xffASE\x01";
const MIN_COMPRESS_BYTES: usize = 4 * 1024;

pub(super) fn encode(raw: &[u8]) -> Result<Cow<'_, [u8]>> {
    if !(MIN_COMPRESS_BYTES..=crate::MAX_SBOM_BYTES).contains(&raw.len()) {
        return Ok(Cow::Borrowed(raw));
    }
    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&u32::try_from(raw.len())?.to_be_bytes());
    let mut encoder = ZlibEncoder::new(header, Compression::fast());
    encoder.write_all(raw)?;
    let stored = encoder.finish()?;
    Ok(if stored.len() < raw.len() {
        Cow::Owned(stored)
    } else {
        Cow::Borrowed(raw)
    })
}

pub(super) fn decode_owned(stored: Vec<u8>) -> Result<Vec<u8>> {
    Ok(match decode(&stored)? {
        Cow::Borrowed(_) => stored,
        Cow::Owned(raw) => raw,
    })
}

pub(super) fn decode(stored: &[u8]) -> Result<Cow<'_, [u8]>> {
    let Some(encoded) = stored.strip_prefix(MAGIC) else {
        return Ok(Cow::Borrowed(stored));
    };
    let (size, payload) = encoded
        .split_first_chunk()
        .context("stored inventory compression header is incomplete")?;
    let size = usize::try_from(u32::from_be_bytes(*size))?;
    ensure!(
        (MIN_COMPRESS_BYTES..=crate::MAX_SBOM_BYTES).contains(&size),
        "stored inventory uncompressed size exceeds its bounds"
    );
    let mut raw = Vec::with_capacity(size + 1);
    let mut decoder = Decompress::new(true);
    let status = decoder
        .decompress_vec(payload, &mut raw, FlushDecompress::Finish)
        .context("could not decompress stored inventory")?;
    ensure!(
        status == Status::StreamEnd
            && raw.len() == size
            && decoder.total_in() == payload.len() as u64,
        "stored inventory compression length does not match"
    );
    Ok(Cow::Owned(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_storage_round_trips_and_checks_bounds() -> Result<()> {
        let legacy = b"{\"bomFormat\":\"CycloneDX\"}";
        assert_eq!(decode_owned(encode(legacy)?.into_owned())?, legacy);
        let original = [b' '; 16 * 1024];
        let compressed = encode(&original)?.into_owned();
        assert!(compressed.len() < original.len() / 10);
        assert_eq!(decode_owned(compressed.clone())?, original);
        let mut malformed = compressed.clone();
        malformed[MAGIC.len()..MAGIC.len() + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode(&malformed).is_err());
        let mut malformed = compressed.clone();
        malformed.push(0);
        assert!(decode(&malformed).is_err());
        assert!(decode(&compressed[..compressed.len() - 1]).is_err());
        let mut malformed = compressed;
        *malformed.last_mut().unwrap() ^= 1;
        assert!(decode(&malformed).is_err());
        Ok(())
    }
}
