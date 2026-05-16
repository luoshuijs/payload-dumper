use std::fs;
use std::sync::Arc;

pub mod cli;
pub mod dumper;
pub mod error;
pub mod extent;
pub mod ops;
pub mod patch;
pub mod payload;
pub mod progress;
pub mod proto;
pub mod reader;
pub mod zip;

pub fn run(config: cli::Config) -> error::Result<()> {
    tracing::info!(payload = %config.payloadfile, out = %config.out.display(), "starting payload dumper");
    fs::create_dir_all(&config.out).map_err(|source| error::Error::Io {
        context: "creating output directory",
        source,
    })?;

    let reader: Arc<dyn reader::ReadAt> = if config.payloadfile.starts_with("http://")
        || config.payloadfile.starts_with("https://")
    {
        Arc::new(reader::HttpRangeReader::open(
            config.payloadfile.clone(),
            &config.headers,
        )?)
    } else {
        Arc::new(reader::LocalFileReader::open(&config.payloadfile)?)
    };

    if config.metadata {
        return extract_metadata(&config, reader.as_ref());
    }

    let location = payload_location(reader.as_ref())?;
    let metadata = read_payload_metadata(reader.as_ref(), location)?;
    let payload_base = location.base;
    dumper::Dumper::new(
        config,
        reader,
        payload_base,
        location.zip_entry_size,
        metadata,
    )
    .run()
}

#[derive(Debug, Clone, Copy)]
struct PayloadLocation {
    base: u64,
    zip_entry_size: Option<u64>,
}

fn extract_metadata(config: &cli::Config, reader: &dyn reader::ReadAt) -> error::Result<()> {
    let entry = zip::find_stored_entry(reader, "META-INF/com/android/metadata")?;
    let len = usize::try_from(entry.size).map_err(|source| {
        error::Error::Dumper(error::DumperError::LengthTooLarge {
            context: "reading OTA metadata entry",
            value: entry.size,
            source,
        })
    })?;
    let data = reader.read_at(entry.offset, len)?;
    let path = config.out.join("metadata");
    fs::write(&path, &data).map_err(|source| error::Error::Io {
        context: "writing metadata file",
        source,
    })?;
    match std::str::from_utf8(&data) {
        Ok(text) => println!("{text}"),
        Err(source) => tracing::warn!(error = %source, "metadata is not valid UTF-8"),
    }
    tracing::info!(path = %path.display(), "wrote OTA metadata");
    println!("Metadata saved to {}", path.display());
    Ok(())
}

fn payload_location(reader: &dyn reader::ReadAt) -> error::Result<PayloadLocation> {
    match zip::find_stored_entry(reader, "payload.bin") {
        Ok(entry) => Ok(PayloadLocation {
            base: entry.offset,
            zip_entry_size: Some(entry.size),
        }),
        Err(error) if is_raw_payload_fallback(&error) => {
            tracing::debug!(error = %error, "input is not a zip with payload.bin; treating as raw payload.bin");
            Ok(PayloadLocation {
                base: 0,
                zip_entry_size: None,
            })
        }
        Err(error) => Err(error),
    }
}

fn is_raw_payload_fallback(error: &error::Error) -> bool {
    matches!(
        error,
        error::Error::Zip(error::ZipError::EocdNotFound)
            | error::Error::Zip(error::ZipError::TooSmall { .. })
    )
}

fn read_payload_metadata(
    reader: &dyn reader::ReadAt,
    location: PayloadLocation,
) -> error::Result<payload::PayloadMetadata> {
    let header = reader.read_at(location.base, 24)?;
    let metadata_len = payload_metadata_len(&header)?;
    if let Some(entry_size) = location.zip_entry_size
        && metadata_len > entry_size
    {
        tracing::error!(
            metadata_len,
            entry_size,
            "payload metadata exceeds ZIP entry size"
        );
        return Err(error::Error::Dumper(
            error::DumperError::MetadataExceedsPayloadEntry {
                metadata_len,
                entry_size,
            },
        ));
    }
    validate_metadata_input_range(reader, location.base, metadata_len)?;
    let metadata_len = usize::try_from(metadata_len).map_err(|source| {
        error::Error::Dumper(error::DumperError::LengthTooLarge {
            context: "reading payload metadata",
            value: metadata_len,
            source,
        })
    })?;
    let metadata = reader.read_at(location.base, metadata_len)?;
    payload::parse_payload_metadata(&metadata)
}

fn validate_metadata_input_range(
    reader: &dyn reader::ReadAt,
    base: u64,
    metadata_len: u64,
) -> error::Result<()> {
    let metadata_end = base.checked_add(metadata_len).ok_or(error::Error::Dumper(
        error::DumperError::ArithmeticOverflow {
            context: "calculating payload metadata input range",
        },
    ))?;
    let input_len = reader.len()?;
    if metadata_end > input_len {
        tracing::error!(
            base,
            metadata_len,
            metadata_end,
            input_len,
            "payload metadata exceeds input length"
        );
        return Err(error::Error::Dumper(
            error::DumperError::MetadataExceedsInput {
                metadata_end,
                input_len,
            },
        ));
    }
    Ok(())
}

fn payload_metadata_len(header: &[u8]) -> error::Result<u64> {
    if header.len() != 24 {
        tracing::warn!(len = header.len(), "payload header is not 24 bytes");
        return Err(error::Error::Parse(error::ParseError::ShortHeader {
            len: header.len(),
        }));
    }

    let manifest_size = u64::from_be_bytes(header[12..20].try_into().expect("slice length"));
    let signature_size = u64::from(u32::from_be_bytes(
        header[20..24].try_into().expect("slice length"),
    ));
    24_u64
        .checked_add(manifest_size)
        .and_then(|len| len.checked_add(signature_size))
        .ok_or(error::Error::Dumper(
            error::DumperError::ArithmeticOverflow {
                context: "calculating payload metadata length",
            },
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryReader {
        bytes: Vec<u8>,
    }

    impl reader::ReadAt for MemoryReader {
        fn len(&self) -> error::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, offset: u64, len: usize) -> error::Result<Vec<u8>> {
            let start = usize::try_from(offset).expect("fixture offset fits usize");
            let end = start.checked_add(len).expect("fixture range fits usize");
            if end > self.bytes.len() {
                return Err(error::Error::ShortRead {
                    offset,
                    expected: len,
                    actual: self.bytes.len().saturating_sub(start),
                });
            }
            Ok(self.bytes[start..end].to_vec())
        }
    }

    fn header_with_sizes(manifest_size: u64, signature_size: u32) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(b"CrAU");
        header.extend_from_slice(&2_u64.to_be_bytes());
        header.extend_from_slice(&manifest_size.to_be_bytes());
        header.extend_from_slice(&signature_size.to_be_bytes());
        header
    }

    fn push_u16(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn stored_zip(name: &str, payload: &[u8]) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let mut bytes = Vec::new();

        let local_header_offset = bytes.len() as u32;
        bytes.extend_from_slice(b"PK\x03\x04");
        push_u16(&mut bytes, 20);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, payload.len() as u32);
        push_u32(&mut bytes, payload.len() as u32);
        push_u16(&mut bytes, name_bytes.len() as u16);
        push_u16(&mut bytes, 0);
        bytes.extend_from_slice(name_bytes);
        bytes.extend_from_slice(payload);

        let central_directory_offset = bytes.len() as u32;
        bytes.extend_from_slice(b"PK\x01\x02");
        push_u16(&mut bytes, 20);
        push_u16(&mut bytes, 20);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, payload.len() as u32);
        push_u32(&mut bytes, payload.len() as u32);
        push_u16(&mut bytes, name_bytes.len() as u16);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, local_header_offset);
        bytes.extend_from_slice(name_bytes);
        let central_directory_size = bytes.len() as u32 - central_directory_offset;

        bytes.extend_from_slice(b"PK\x05\x06");
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, central_directory_size);
        push_u32(&mut bytes, central_directory_offset);
        push_u16(&mut bytes, 0);

        bytes
    }

    #[test]
    fn payload_location_falls_back_to_raw_for_non_zip_input() {
        let reader = MemoryReader { bytes: vec![0; 32] };

        let location = payload_location(&reader).expect("non-zip payload falls back to raw");

        assert_eq!(location.base, 0);
        assert_eq!(location.zip_entry_size, None);
    }

    #[test]
    fn payload_location_returns_entry_not_found_for_zip_without_payload_bin() {
        let reader = MemoryReader {
            bytes: stored_zip("metadata.txt", b"not payload"),
        };

        let error = payload_location(&reader).expect_err("valid zip without payload.bin fails");

        assert!(matches!(
            error,
            error::Error::Zip(error::ZipError::EntryNotFound { name }) if name == "payload.bin"
        ));
    }

    #[test]
    fn metadata_len_rejects_overflow_before_usize_conversion() {
        let error = payload_metadata_len(&header_with_sizes(u64::MAX, 1))
            .expect_err("overflow is rejected");

        assert!(matches!(
            error,
            error::Error::Dumper(error::DumperError::ArithmeticOverflow { .. })
        ));
    }

    #[test]
    fn metadata_len_rejects_short_header_without_indexing() {
        let error = payload_metadata_len(b"CrAU").expect_err("short header is rejected");

        assert!(matches!(
            error,
            error::Error::Parse(error::ParseError::ShortHeader { len: 4 })
        ));
    }

    #[test]
    fn read_payload_metadata_rejects_metadata_beyond_zip_entry_size() {
        let reader = MemoryReader {
            bytes: header_with_sizes(1, 0),
        };

        let error = read_payload_metadata(
            &reader,
            PayloadLocation {
                base: 0,
                zip_entry_size: Some(24),
            },
        )
        .expect_err("metadata length beyond entry is rejected");

        assert!(matches!(
            error,
            error::Error::Dumper(error::DumperError::MetadataExceedsPayloadEntry {
                metadata_len: 25,
                entry_size: 24,
            })
        ));
    }

    #[test]
    fn read_payload_metadata_rejects_metadata_beyond_raw_input_len() {
        let reader = MemoryReader {
            bytes: header_with_sizes(100, 0),
        };

        let error = read_payload_metadata(
            &reader,
            PayloadLocation {
                base: 0,
                zip_entry_size: None,
            },
        )
        .expect_err("metadata length beyond input is rejected");

        assert!(matches!(
            error,
            error::Error::Dumper(error::DumperError::MetadataExceedsInput {
                metadata_end: 124,
                input_len: 24,
            })
        ));
    }
}
