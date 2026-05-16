use prost::Message;

use crate::proto::chromeos_update_engine::DeltaArchiveManifest;

#[derive(Debug, Clone)]
pub struct PayloadMetadata {
    pub manifest: DeltaArchiveManifest,
    pub block_size: u32,
    pub data_offset: u64,
    pub metadata_signature: Vec<u8>,
}

pub fn parse_payload_metadata(bytes: &[u8]) -> crate::error::Result<PayloadMetadata> {
    if bytes.len() < 24 {
        tracing::warn!(len = bytes.len(), "payload header is too short");
        return Err(crate::error::Error::Parse(
            crate::error::ParseError::ShortHeader { len: bytes.len() },
        ));
    }
    if &bytes[0..4] != b"CrAU" {
        let found = bytes[0..4].try_into().expect("slice length is four");
        tracing::warn!(?found, "bad payload magic");
        return Err(crate::error::Error::Parse(
            crate::error::ParseError::BadMagic { found },
        ));
    }

    let version = u64::from_be_bytes(bytes[4..12].try_into().expect("slice length is eight"));
    if version != 2 {
        tracing::warn!(version, "unsupported payload version");
        return Err(crate::error::Error::Parse(
            crate::error::ParseError::UnsupportedVersion(version),
        ));
    }

    let manifest_size_raw =
        u64::from_be_bytes(bytes[12..20].try_into().expect("slice length is eight"));
    let manifest_size = usize::try_from(manifest_size_raw).map_err(|source| {
        tracing::error!(
            manifest_size = manifest_size_raw,
            "payload manifest size is too large"
        );
        crate::error::Error::Parse(crate::error::ParseError::SizeTooLarge {
            field: "manifest",
            value: manifest_size_raw,
            source,
        })
    })?;
    let signature_size_raw = u64::from(u32::from_be_bytes(
        bytes[20..24].try_into().expect("slice length is four"),
    ));
    let signature_size = usize::try_from(signature_size_raw).map_err(|source| {
        tracing::error!(
            signature_size = signature_size_raw,
            "payload signature size is too large"
        );
        crate::error::Error::Parse(crate::error::ParseError::SizeTooLarge {
            field: "signature",
            value: signature_size_raw,
            source,
        })
    })?;
    let manifest_start: usize = 24;
    let manifest_end = manifest_start.checked_add(manifest_size).ok_or_else(|| {
        tracing::error!(
            manifest_start,
            manifest_size,
            "payload manifest end offset overflow"
        );
        crate::error::Error::Parse(crate::error::ParseError::SizeOverflow {
            context: "manifest end offset",
        })
    })?;
    let signature_end = manifest_end.checked_add(signature_size).ok_or_else(|| {
        tracing::error!(
            manifest_end,
            signature_size,
            "payload signature end offset overflow"
        );
        crate::error::Error::Parse(crate::error::ParseError::SizeOverflow {
            context: "signature end offset",
        })
    })?;
    if bytes.len() < signature_end {
        tracing::warn!(
            needed = signature_end,
            actual = bytes.len(),
            "payload metadata is too short"
        );
        return Err(crate::error::Error::Parse(
            crate::error::ParseError::ShortMetadata {
                needed: signature_end,
                actual: bytes.len(),
            },
        ));
    }

    let manifest =
        DeltaArchiveManifest::decode(&bytes[manifest_start..manifest_end]).map_err(|source| {
            tracing::warn!(error = %source, "failed to parse protobuf manifest");
            crate::error::Error::Parse(crate::error::ParseError::Proto { source })
        })?;
    let block_size = manifest.block_size.unwrap_or(4096);

    tracing::info!(
        version,
        manifest_size,
        signature_size,
        block_size,
        "parsed payload metadata"
    );

    Ok(PayloadMetadata {
        manifest,
        block_size,
        data_offset: signature_end as u64,
        metadata_signature: bytes[manifest_end..signature_end].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload_bytes(manifest: &DeltaArchiveManifest) -> Vec<u8> {
        let mut manifest_bytes = Vec::new();
        manifest
            .encode(&mut manifest_bytes)
            .expect("manifest encodes");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"CrAU");
        bytes.extend_from_slice(&2u64.to_be_bytes());
        bytes.extend_from_slice(&(manifest_bytes.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&manifest_bytes);
        bytes
    }

    fn header_with_sizes(manifest_size: u64, signature_size: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"CrAU");
        bytes.extend_from_slice(&2u64.to_be_bytes());
        bytes.extend_from_slice(&manifest_size.to_be_bytes());
        bytes.extend_from_slice(&signature_size.to_be_bytes());
        bytes
    }

    #[test]
    fn rejects_short_header() {
        let error = parse_payload_metadata(b"CrAU").expect_err("short header fails");
        assert!(format!("{error}").contains("payload header is too short"));
    }

    #[test]
    fn parses_valid_header_and_manifest() {
        let manifest = DeltaArchiveManifest {
            block_size: Some(4096),
            ..Default::default()
        };
        let parsed = parse_payload_metadata(&payload_bytes(&manifest)).expect("payload parses");
        assert_eq!(parsed.block_size, 4096);
        assert!(parsed.data_offset > 24);
    }

    #[test]
    fn rejects_metadata_size_overflow() {
        let error =
            parse_payload_metadata(&header_with_sizes(u64::MAX, 0)).expect_err("overflow fails");
        assert!(matches!(
            error,
            crate::error::Error::Parse(crate::error::ParseError::SizeOverflow { .. })
        ));
    }
}
