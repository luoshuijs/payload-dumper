use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};

use bzip2::read::BzDecoder;
use sha2::{Digest, Sha256};
use xz2::read::XzDecoder;

use crate::error::OperationError;
use crate::proto::chromeos_update_engine::InstallOperation;
use crate::proto::chromeos_update_engine::install_operation::Type;

pub struct OperationContext<'a> {
    pub partition: &'a str,
    pub block_size: u32,
}

pub fn apply_full_operation(
    context: &OperationContext<'_>,
    op: &InstallOperation,
    data: &[u8],
    out: &mut File,
) -> crate::error::Result<()> {
    let op_type = Type::try_from(op.r#type).map_err(|_| {
        tracing::error!(
            partition = context.partition,
            op_type = op.r#type,
            "unknown full operation"
        );
        OperationError::Unsupported {
            op_type: op.r#type,
            partition: context.partition.to_owned(),
        }
    })?;
    tracing::debug!(
        partition = context.partition,
        op_type = op_type.as_str_name(),
        "applying full operation"
    );

    if !matches!(
        op_type,
        Type::Replace | Type::ReplaceBz | Type::ReplaceXz | Type::Zero | Type::Zstd | Type::Discard
    ) {
        tracing::error!(
            partition = context.partition,
            op_type = op.r#type,
            "unsupported full operation"
        );
        return Err(OperationError::Unsupported {
            op_type: op.r#type,
            partition: context.partition.to_owned(),
        }
        .into());
    }

    verify_hash(context, op, data)?;
    let expected_len = crate::extent::checked_extents_len(&op.dst_extents, context.block_size)?;

    match op_type {
        Type::Replace => {
            crate::extent::write_extents(out, &op.dst_extents, context.block_size, data)
        }
        Type::ReplaceBz => {
            let decompressed = decompress_bzip2(data, expected_len)?;
            crate::extent::write_extents(out, &op.dst_extents, context.block_size, &decompressed)
        }
        Type::ReplaceXz => {
            let decompressed = decompress_xz(data, expected_len)?;
            crate::extent::write_extents(out, &op.dst_extents, context.block_size, &decompressed)
        }
        Type::Zero => crate::extent::write_zero_extents(out, &op.dst_extents, context.block_size),
        Type::Discard => {
            tracing::debug!(partition = context.partition, "discard operation skipped");
            Ok(())
        }
        Type::Zstd => {
            let decompressed =
                decompress_zstd(data, expected_len).map_err(|source| match source {
                    crate::error::Error::Operation(OperationError::Decompression { .. }) => {
                        tracing::error!(
                            partition = context.partition,
                            "Zstandard decompression failed"
                        );
                        source
                    }
                    _ => source,
                })?;
            crate::extent::write_extents(out, &op.dst_extents, context.block_size, &decompressed)
        }
        _ => unreachable!("unsupported operations returned before dispatch"),
    }
}

pub fn apply_diff_operation(
    context: &OperationContext<'_>,
    op: &InstallOperation,
    data: &[u8],
    old: &mut File,
    out: &mut File,
) -> crate::error::Result<()> {
    let op_type = Type::try_from(op.r#type).map_err(|_| {
        tracing::error!(
            partition = context.partition,
            op_type = op.r#type,
            "unknown diff operation"
        );
        OperationError::Unsupported {
            op_type: op.r#type,
            partition: context.partition.to_owned(),
        }
    })?;
    tracing::debug!(
        partition = context.partition,
        op_type = op_type.as_str_name(),
        "applying diff operation"
    );

    match op_type {
        Type::SourceCopy => {
            verify_hash(context, op, data)?;
            let source = read_source_extents(old, &op.src_extents, context.block_size)?;
            verify_source_hash(context, op, &source)?;
            crate::extent::write_extents(out, &op.dst_extents, context.block_size, &source)
        }
        Type::SourceBsdiff | Type::BrotliBsdiff => {
            verify_hash(context, op, data)?;
            let expected_len =
                crate::extent::checked_extents_len(&op.dst_extents, context.block_size)?;
            let source = read_source_extents(old, &op.src_extents, context.block_size)?;
            verify_source_hash(context, op, &source)?;
            let patch_data;
            let patch = if op_type == Type::BrotliBsdiff {
                patch_data = brotli_bsdiff_patch_data(data)?;
                patch_data.as_slice()
            } else {
                data
            };
            let patched =
                crate::patch::apply_patch_with_expected_len(&source, patch, expected_len)?;
            crate::extent::write_extents(out, &op.dst_extents, context.block_size, &patched)
        }
        _ => apply_full_operation(context, op, data, out),
    }
}

fn brotli_bsdiff_patch_data(data: &[u8]) -> crate::error::Result<Vec<u8>> {
    if data.starts_with(b"BSDIFF40") || data.starts_with(b"BSDF2") {
        tracing::debug!(len = data.len(), "BROTLI_BSDIFF patch is already unwrapped");
        return Ok(data.to_vec());
    }

    tracing::debug!(
        compressed_len = data.len(),
        "decompressing BROTLI_BSDIFF patch blob"
    );
    let cap = brotli_wrapped_patch_cap(data.len())?;
    let mut decoder = brotli::Decompressor::new(Cursor::new(data), 4096);
    let mut decompressed = Vec::new();
    decoder
        .by_ref()
        .take(cap)
        .read_to_end(&mut decompressed)
        .map_err(|source| {
            tracing::error!(error = %source, "BROTLI_BSDIFF patch decompression failed");
            OperationError::Decompression {
                context: "decompressing BROTLI_BSDIFF patch data",
                source,
            }
        })?;
    if decompressed.len() as u64 == cap {
        let mut trailing = [0; 1];
        if decoder.read(&mut trailing).map_err(|source| {
            tracing::error!(error = %source, "BROTLI_BSDIFF patch decompression failed");
            OperationError::Decompression {
                context: "decompressing BROTLI_BSDIFF patch data",
                source,
            }
        })? != 0
        {
            tracing::error!(cap, "BROTLI_BSDIFF patch exceeds decompression cap");
            return Err(OperationError::ExtentOverflow {
                context: "decompressing BROTLI_BSDIFF patch data",
                start_block: 0,
                num_blocks: cap,
                block_size: 1,
            }
            .into());
        }
    }
    tracing::debug!(
        decompressed_len = decompressed.len(),
        "decompressed BROTLI_BSDIFF patch blob"
    );
    Ok(decompressed)
}

fn brotli_wrapped_patch_cap(compressed_len: usize) -> crate::error::Result<u64> {
    const MIN_CAP: usize = 64 * 1024 * 1024;
    const RATIO_CAP: usize = 128;
    compressed_len
        .checked_mul(RATIO_CAP)
        .and_then(|cap| cap.checked_add(MIN_CAP))
        .and_then(|cap| u64::try_from(cap).ok())
        .ok_or(
            OperationError::ExtentOverflow {
                context: "calculating BROTLI_BSDIFF patch decompression cap",
                start_block: 0,
                num_blocks: compressed_len as u64,
                block_size: RATIO_CAP as u32,
            }
            .into(),
        )
}

fn read_source_extents(
    old: &mut File,
    extents: &[crate::proto::chromeos_update_engine::Extent],
    block_size: u32,
) -> crate::error::Result<Vec<u8>> {
    let total_len = crate::extent::checked_extents_len(extents, block_size)?;
    let capacity = usize::try_from(total_len).map_err(|_| OperationError::ExtentOverflow {
        context: "allocating source extent buffer",
        start_block: 0,
        num_blocks: total_len,
        block_size: 1,
    })?;
    let mut source = Vec::with_capacity(capacity);

    for extent in extents {
        let len = crate::extent::checked_extent_len(extent, block_size)?;
        let len_usize = usize::try_from(len).map_err(|_| OperationError::ExtentOverflow {
            context: "allocating source extent chunk",
            start_block: extent.start_block.unwrap_or(0),
            num_blocks: extent.num_blocks.unwrap_or(0),
            block_size,
        })?;
        let start = source.len();
        source.resize(start + len_usize, 0);

        if extent.start_block == Some(u64::MAX) {
            tracing::debug!(len, "reading sparse source extent as zeroes");
            continue;
        }

        let offset = crate::extent::checked_extent_offset(extent, block_size)?;
        tracing::debug!(offset, len, "reading source extent");
        old.seek(SeekFrom::Start(offset))
            .map_err(|source| crate::error::Error::Io {
                context: "seeking old image",
                source,
            })?;
        old.read_exact(&mut source[start..])
            .map_err(|source| crate::error::Error::Io {
                context: "reading old image extent",
                source,
            })?;
    }

    Ok(source)
}

fn read_bounded_decompressed(
    reader: &mut impl Read,
    expected_len: u64,
    context: &'static str,
) -> crate::error::Result<Vec<u8>> {
    let limit = expected_len
        .checked_add(1)
        .ok_or(OperationError::ExtentOverflow {
            context: "calculating decompression length limit",
            start_block: 0,
            num_blocks: expected_len,
            block_size: 1,
        })?;
    let mut decompressed = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut decompressed)
        .map_err(|source| {
            tracing::error!(context, "decompression failed");
            OperationError::Decompression { context, source }
        })?;
    let actual = decompressed.len() as u64;
    if actual != expected_len {
        tracing::error!(
            expected = expected_len,
            actual,
            "decompressed length mismatch"
        );
        return Err(OperationError::ExtentLengthMismatch {
            expected: expected_len,
            actual,
        }
        .into());
    }

    Ok(decompressed)
}

fn decompress_bzip2(data: &[u8], expected_len: u64) -> crate::error::Result<Vec<u8>> {
    let mut decoder = BzDecoder::new(data);
    read_bounded_decompressed(
        &mut decoder,
        expected_len,
        "decompressing bzip2 operation data",
    )
}

fn decompress_xz(data: &[u8], expected_len: u64) -> crate::error::Result<Vec<u8>> {
    let mut decoder = XzDecoder::new(data);
    read_bounded_decompressed(
        &mut decoder,
        expected_len,
        "decompressing XZ operation data",
    )
}

fn decompress_zstd(data: &[u8], expected_len: u64) -> crate::error::Result<Vec<u8>> {
    let mut decoder = zstd::stream::Decoder::new(Cursor::new(data)).map_err(|source| {
        tracing::error!("Zstandard decompression failed");
        OperationError::Decompression {
            context: "decompressing Zstandard operation data",
            source,
        }
    })?;
    read_bounded_decompressed(
        &mut decoder,
        expected_len,
        "decompressing Zstandard operation data",
    )
}

fn verify_hash(
    context: &OperationContext<'_>,
    op: &InstallOperation,
    data: &[u8],
) -> crate::error::Result<()> {
    let Some(expected) = &op.data_sha256_hash else {
        return Ok(());
    };
    if expected.is_empty() {
        tracing::debug!(
            partition = context.partition,
            "empty operation data hash skipped"
        );
        return Ok(());
    }
    let actual = Sha256::digest(data).to_vec();
    if expected != &actual {
        tracing::error!(
            partition = context.partition,
            "operation data hash mismatch"
        );
        return Err(OperationError::HashMismatch {
            partition: context.partition.to_owned(),
            expected: expected.clone(),
            actual,
        }
        .into());
    }
    Ok(())
}

fn verify_source_hash(
    context: &OperationContext<'_>,
    op: &InstallOperation,
    source_data: &[u8],
) -> crate::error::Result<()> {
    let Some(expected) = &op.src_sha256_hash else {
        return Ok(());
    };
    if expected.is_empty() {
        tracing::debug!(
            partition = context.partition,
            "empty operation source hash skipped"
        );
        return Ok(());
    }
    let actual = Sha256::digest(source_data).to_vec();
    if expected != &actual {
        tracing::error!(
            partition = context.partition,
            "operation source hash mismatch"
        );
        return Err(OperationError::HashMismatch {
            partition: context.partition.to_owned(),
            expected: expected.clone(),
            actual,
        }
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek, SeekFrom};

    use bzip2::Compression;
    use bzip2::write::BzEncoder;
    use sha2::{Digest, Sha256};
    use xz2::write::XzEncoder;

    use crate::proto::chromeos_update_engine::install_operation::Type;
    use crate::proto::chromeos_update_engine::{Extent, InstallOperation};

    const BSDIFF_OPERATION: i32 = 3;

    fn operation(op_type: Type, data_sha256_hash: Option<Vec<u8>>) -> InstallOperation {
        InstallOperation {
            r#type: op_type as i32,
            data_offset: None,
            data_length: None,
            src_extents: Vec::new(),
            src_length: None,
            dst_extents: vec![Extent {
                start_block: Some(0),
                num_blocks: Some(1),
            }],
            dst_length: None,
            data_sha256_hash,
            src_sha256_hash: None,
        }
    }

    fn apply_and_read(op: &InstallOperation, data: &[u8]) -> Vec<u8> {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut out = tempfile::tempfile().expect("create temp file");

        super::apply_full_operation(&context, op, data, &mut out).expect("apply operation");

        out.seek(SeekFrom::Start(0)).expect("seek temp file");
        let mut actual = Vec::new();
        out.read_to_end(&mut actual).expect("read temp file");
        actual
    }

    #[test]
    fn apply_full_operation_writes_replace_data_to_destination_extents() {
        let data = b"abcd";
        let hash = Sha256::digest(data).to_vec();
        let op = operation(Type::Replace, Some(hash));

        assert_eq!(apply_and_read(&op, data), b"abcd");
    }

    #[test]
    fn apply_full_operation_writes_zeroes_to_destination_extents() {
        let op = operation(Type::Zero, None);

        assert_eq!(apply_and_read(&op, b""), b"\0\0\0\0");
    }

    #[test]
    fn apply_full_operation_treats_discard_as_no_write() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut out = tempfile::tempfile().expect("create temp file");
        std::io::Write::write_all(&mut out, b"keep").expect("seed output image");
        let op = operation(Type::Discard, None);

        super::apply_full_operation(&context, &op, b"", &mut out).expect("apply discard");

        assert_eq!(read_all(&mut out), b"keep");
    }

    #[test]
    fn apply_full_operation_skips_present_empty_data_hash() {
        let op = operation(Type::Zero, Some(Vec::new()));

        assert_eq!(apply_and_read(&op, b""), b"\0\0\0\0");
    }

    #[test]
    fn apply_full_operation_decompresses_bzip2_replace_data() {
        let mut encoder = BzEncoder::new(Vec::new(), Compression::best());
        std::io::Write::write_all(&mut encoder, b"abcd").expect("write bzip2 data");
        let data = encoder.finish().expect("finish bzip2 data");
        let op = operation(Type::ReplaceBz, None);

        assert_eq!(apply_and_read(&op, &data), b"abcd");
    }

    #[test]
    fn apply_full_operation_rejects_overlong_bzip2_replace_data() {
        let mut encoder = BzEncoder::new(Vec::new(), Compression::best());
        std::io::Write::write_all(&mut encoder, b"abcde").expect("write bzip2 data");
        let data = encoder.finish().expect("finish bzip2 data");
        let op = operation(Type::ReplaceBz, None);
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut out = tempfile::tempfile().expect("create temp file");

        let error = super::apply_full_operation(&context, &op, &data, &mut out).unwrap_err();

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::ExtentLengthMismatch {
                expected: 4,
                actual: 5
            })
        ));
    }

    #[test]
    fn apply_full_operation_decompresses_xz_replace_data() {
        let mut encoder = XzEncoder::new(Vec::new(), 6);
        std::io::Write::write_all(&mut encoder, b"abcd").expect("write XZ data");
        let data = encoder.finish().expect("finish XZ data");
        let op = operation(Type::ReplaceXz, None);

        assert_eq!(apply_and_read(&op, &data), b"abcd");
    }

    #[test]
    fn apply_full_operation_decompresses_zstd_replace_data() {
        let data = zstd::stream::encode_all(&b"abcd"[..], 0).expect("encode Zstandard data");
        let op = operation(Type::Zstd, None);

        assert_eq!(apply_and_read(&op, &data), b"abcd");
    }

    #[test]
    fn apply_full_operation_rejects_hash_mismatch() {
        let op = operation(Type::Replace, Some(vec![0; 32]));
        let context = super::OperationContext {
            partition: "vendor",
            block_size: 4,
        };
        let mut out = tempfile::tempfile().expect("create temp file");

        let error = super::apply_full_operation(&context, &op, b"abcd", &mut out).unwrap_err();

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::HashMismatch {
                partition,
                ..
            }) if partition == "vendor"
        ));
    }

    #[test]
    fn apply_full_operation_rejects_unsupported_operation() {
        let mut op = operation(Type::Replace, None);
        op.r#type = BSDIFF_OPERATION;
        let context = super::OperationContext {
            partition: "product",
            block_size: 4,
        };
        let mut out = tempfile::tempfile().expect("create temp file");

        let error = super::apply_full_operation(&context, &op, b"", &mut out).unwrap_err();

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::Unsupported {
                partition,
                op_type,
            }) if partition == "product" && op_type == BSDIFF_OPERATION
        ));
    }

    #[test]
    fn apply_full_operation_reports_unsupported_before_hash_mismatch() {
        let mut op = operation(Type::Replace, Some(vec![0; 32]));
        op.r#type = BSDIFF_OPERATION;
        let context = super::OperationContext {
            partition: "product",
            block_size: 4,
        };
        let mut out = tempfile::tempfile().expect("create temp file");

        let error = super::apply_full_operation(&context, &op, b"mismatch", &mut out).unwrap_err();

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::Unsupported {
                partition,
                op_type,
            }) if partition == "product" && op_type == BSDIFF_OPERATION
        ));
    }

    fn source_operation(op_type: Type) -> InstallOperation {
        InstallOperation {
            r#type: op_type as i32,
            data_offset: None,
            data_length: None,
            src_extents: vec![Extent {
                start_block: Some(1),
                num_blocks: Some(1),
            }],
            src_length: None,
            dst_extents: vec![Extent {
                start_block: Some(0),
                num_blocks: Some(1),
            }],
            dst_length: None,
            data_sha256_hash: None,
            src_sha256_hash: None,
        }
    }

    fn read_all(file: &mut std::fs::File) -> Vec<u8> {
        file.seek(SeekFrom::Start(0)).expect("seek temp file");
        let mut actual = Vec::new();
        file.read_to_end(&mut actual).expect("read temp file");
        actual
    }

    fn bsdf2_patch(control_alg: u8, diff_alg: u8, extra_alg: u8) -> Vec<u8> {
        bsdf2_patch_with_output_len(control_alg, diff_alg, extra_alg, 4)
    }

    fn bsdf2_patch_with_output_len(
        control_alg: u8,
        diff_alg: u8,
        extra_alg: u8,
        output_len: i64,
    ) -> Vec<u8> {
        let mut control = Vec::new();
        control.extend_from_slice(&4_i64.to_le_bytes());
        control.extend_from_slice(&0_i64.to_le_bytes());
        control.extend_from_slice(&0_i64.to_le_bytes());
        let diff = [1, 1, 1, 1];
        let extra = [];
        let control = encode_patch_section(control_alg, &control);
        let diff = encode_patch_section(diff_alg, &diff);
        let extra = encode_patch_section(extra_alg, &extra);

        let mut patch = Vec::new();
        patch.extend_from_slice(b"BSDF2");
        patch.extend_from_slice(&[control_alg, diff_alg, extra_alg]);
        patch.extend_from_slice(&(control.len() as i64).to_le_bytes());
        patch.extend_from_slice(&(diff.len() as i64).to_le_bytes());
        patch.extend_from_slice(&output_len.to_le_bytes());
        patch.extend_from_slice(&control);
        patch.extend_from_slice(&diff);
        patch.extend_from_slice(&extra);
        patch
    }

    fn encode_patch_section(algorithm: u8, data: &[u8]) -> Vec<u8> {
        match algorithm {
            0 => data.to_vec(),
            2 => {
                let mut compressed = Vec::new();
                {
                    let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
                    std::io::Write::write_all(&mut writer, data).expect("write brotli data");
                }
                compressed
            }
            _ => unreachable!("test helper only supports raw and brotli"),
        }
    }

    fn brotli_compress(data: &[u8]) -> Vec<u8> {
        let mut compressed = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
            std::io::Write::write_all(&mut writer, data).expect("write brotli data");
        }
        compressed
    }

    fn bsdiff40_patch(source: &[u8], target: &[u8]) -> Vec<u8> {
        let mut patch = Vec::new();
        qbsdiff::Bsdiff::new(source, target)
            .compare(std::io::Cursor::new(&mut patch))
            .expect("create BSDIFF40 patch");
        patch
    }

    #[test]
    fn apply_diff_operation_copies_source_extents_from_old_image() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipdata").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::SourceCopy);

        super::apply_diff_operation(&context, &op, b"", &mut old, &mut out)
            .expect("apply source copy");

        assert_eq!(read_all(&mut out), b"data");
    }

    #[test]
    fn apply_diff_operation_accepts_matching_source_hash() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipdata").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let mut op = source_operation(Type::SourceCopy);
        op.src_sha256_hash = Some(Sha256::digest(b"data").to_vec());

        super::apply_diff_operation(&context, &op, b"", &mut old, &mut out)
            .expect("apply source copy");

        assert_eq!(read_all(&mut out), b"data");
    }

    #[test]
    fn apply_diff_operation_rejects_mismatched_source_hash() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipdata").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let mut op = source_operation(Type::SourceCopy);
        op.src_sha256_hash = Some(vec![0; 32]);

        let error = super::apply_diff_operation(&context, &op, b"", &mut old, &mut out)
            .expect_err("source hash mismatch fails");

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::HashMismatch {
                partition,
                ..
            }) if partition == "system"
        ));
        assert_eq!(out.metadata().expect("read output metadata").len(), 0);
    }

    #[test]
    fn apply_diff_operation_rejects_mismatched_patch_source_hash_before_patching() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let mut op = source_operation(Type::SourceBsdiff);
        op.src_sha256_hash = Some(vec![0; 32]);

        let error = super::apply_diff_operation(&context, &op, b"not a patch", &mut old, &mut out)
            .expect_err("source hash mismatch fails before patch parse");

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::HashMismatch { .. })
        ));
    }

    #[test]
    fn apply_diff_operation_applies_source_bsdf2_patch() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::SourceBsdiff);
        let patch = bsdf2_patch(0, 0, 0);

        super::apply_diff_operation(&context, &op, &patch, &mut old, &mut out)
            .expect("apply source patch");

        assert_eq!(read_all(&mut out), b"bcde");
    }

    #[test]
    fn apply_diff_operation_applies_brotli_bsdiff_patch() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::BrotliBsdiff);
        let patch = bsdf2_patch(2, 2, 2);

        super::apply_diff_operation(&context, &op, &patch, &mut old, &mut out)
            .expect("apply brotli bsdiff patch");

        assert_eq!(read_all(&mut out), b"bcde");
    }

    #[test]
    fn apply_diff_operation_applies_brotli_wrapped_brotli_bsdiff_patch() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::BrotliBsdiff);
        let patch = brotli_compress(&bsdf2_patch(0, 0, 0));

        super::apply_diff_operation(&context, &op, &patch, &mut old, &mut out)
            .expect("apply brotli-wrapped brotli bsdiff patch");

        assert_eq!(read_all(&mut out), b"bcde");
    }

    #[test]
    fn apply_diff_operation_keeps_unwrapped_brotli_bsdiff_patch_by_magic() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::BrotliBsdiff);
        let patch = bsdf2_patch(0, 0, 0);

        super::apply_diff_operation(&context, &op, &patch, &mut old, &mut out)
            .expect("apply unwrapped brotli bsdiff patch");

        assert_eq!(read_all(&mut out), b"bcde");
    }

    #[test]
    fn apply_diff_operation_keeps_unwrapped_bsdiff40_brotli_bsdiff_patch_by_magic() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::BrotliBsdiff);
        let patch = bsdiff40_patch(b"abcd", b"wxyz");
        assert!(patch.starts_with(b"BSDIFF40"));

        super::apply_diff_operation(&context, &op, &patch, &mut old, &mut out)
            .expect("apply unwrapped BSDIFF40 brotli bsdiff patch");

        assert_eq!(read_all(&mut out), b"wxyz");
    }

    #[test]
    fn apply_diff_operation_preserves_brotli_bsdiff_decompression_source_error() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::BrotliBsdiff);

        let error = super::apply_diff_operation(&context, &op, b"not brotli", &mut old, &mut out)
            .expect_err("corrupt brotli blob fails");

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::Decompression {
                context: "decompressing BROTLI_BSDIFF patch data",
                ..
            })
        ));
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn brotli_bsdiff_decompression_cap_rejects_overflow() {
        let error = super::brotli_wrapped_patch_cap(usize::MAX).expect_err("cap overflow fails");

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::ExtentOverflow {
                context: "calculating BROTLI_BSDIFF patch decompression cap",
                ..
            })
        ));
    }

    #[test]
    fn apply_diff_operation_rejects_patch_output_dst_length_mismatch_before_writing() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::SourceBsdiff);
        let patch = bsdf2_patch_with_output_len(0, 0, 0, 5);

        let error = super::apply_diff_operation(&context, &op, &patch, &mut old, &mut out)
            .expect_err("dst mismatch fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::OutputLengthMismatch {
                expected: 4,
                actual: 5,
            })
        ));
        assert_eq!(out.metadata().expect("read output metadata").len(), 0);
    }

    #[test]
    fn apply_diff_operation_preserves_patch_errors() {
        let context = super::OperationContext {
            partition: "system",
            block_size: 4,
        };
        let mut old = tempfile::tempfile().expect("create old image");
        std::io::Write::write_all(&mut old, b"skipabcd").expect("write old image");
        let mut out = tempfile::tempfile().expect("create output image");
        let op = source_operation(Type::BrotliBsdiff);

        let error = super::apply_diff_operation(&context, &op, b"BSDF2", &mut old, &mut out)
            .expect_err("bad patch fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::ShortPatch { .. })
        ));
    }
}
