use std::io::{Cursor, Read};

use crate::error::PatchError;

const HEADER_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchHeader {
    pub control_len: u64,
    pub diff_len: u64,
    pub output_len: u64,
    pub format: PatchFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchFormat {
    Bsdiff40,
    Bsdf2 {
        control_alg: u8,
        diff_alg: u8,
        extra_alg: u8,
    },
}

pub fn read_patch_header(data: &[u8]) -> crate::error::Result<PatchHeader> {
    if data.len() < HEADER_LEN {
        tracing::error!(len = data.len(), "patch header is too short");
        return Err(PatchError::ShortPatch { len: data.len() }.into());
    }

    let format = if &data[..8] == b"BSDIFF40" {
        PatchFormat::Bsdiff40
    } else if &data[..5] == b"BSDF2" {
        PatchFormat::Bsdf2 {
            control_alg: data[5],
            diff_alg: data[6],
            extra_alg: data[7],
        }
    } else {
        tracing::error!(magic = ?&data[..8], "unsupported patch magic");
        return Err(PatchError::BadMagic.into());
    };

    let control_len = i64::from_le_bytes(data[8..16].try_into().expect("slice length"));
    let diff_len = i64::from_le_bytes(data[16..24].try_into().expect("slice length"));
    let output_len = i64::from_le_bytes(data[24..32].try_into().expect("slice length"));
    if control_len < 0 || diff_len < 0 || output_len < 0 {
        tracing::error!(
            control_len,
            diff_len,
            output_len,
            "patch header contains negative length"
        );
        return Err(PatchError::NegativeLength {
            control_len,
            diff_len,
            output_len,
        }
        .into());
    }
    let control_len = control_len as u64;
    let diff_len = diff_len as u64;
    let output_len = output_len as u64;
    tracing::debug!(
        control_len,
        diff_len,
        output_len,
        format = ?format,
        "parsed patch header"
    );

    Ok(PatchHeader {
        control_len,
        diff_len,
        output_len,
        format,
    })
}

pub fn apply_patch(old: &[u8], patch: &[u8]) -> crate::error::Result<Vec<u8>> {
    let header = read_patch_header(patch)?;
    let expected_len = usize_len(header.output_len, "converting patch output length")?;
    apply_patch_with_header(old, patch, header, expected_len)
}

pub fn apply_patch_with_expected_len(
    old: &[u8],
    patch: &[u8],
    expected_len: u64,
) -> crate::error::Result<Vec<u8>> {
    let expected_len = usize_len(expected_len, "converting expected patch output length")?;
    let header = read_patch_header(patch)?;
    let actual_len = usize_len(header.output_len, "converting patch output length")?;
    if actual_len != expected_len {
        tracing::error!(
            expected = expected_len,
            actual = actual_len,
            "patch output length does not match expected length"
        );
        return Err(PatchError::OutputLengthMismatch {
            expected: expected_len,
            actual: actual_len,
        }
        .into());
    }
    apply_patch_with_header(old, patch, header, expected_len)
}

fn apply_patch_with_header(
    old: &[u8],
    patch: &[u8],
    header: PatchHeader,
    expected_len: usize,
) -> crate::error::Result<Vec<u8>> {
    match header.format {
        PatchFormat::Bsdiff40 => apply_bsdiff40(old, patch, expected_len),
        PatchFormat::Bsdf2 {
            control_alg,
            diff_alg,
            extra_alg,
        } => apply_bsdf2(
            old,
            patch,
            header,
            expected_len,
            control_alg,
            diff_alg,
            extra_alg,
        ),
    }
}

fn apply_bsdiff40(old: &[u8], patch: &[u8], expected_len: usize) -> crate::error::Result<Vec<u8>> {
    let patcher = qbsdiff::Bspatch::new(patch).map_err(|source| {
        tracing::error!(error = %source, "failed to initialize BSDIFF40 patcher");
        PatchError::Apply { source }
    })?;
    let hint =
        usize::try_from(patcher.hint_target_size()).map_err(|_| PatchError::LengthOverflow {
            context: "preallocating BSDIFF40 target",
        })?;
    if hint != expected_len {
        tracing::error!(
            expected = expected_len,
            actual = hint,
            "BSDIFF40 output length hint does not match expected length"
        );
        return Err(PatchError::OutputLengthMismatch {
            expected: expected_len,
            actual: hint,
        }
        .into());
    }
    let mut target = Vec::with_capacity(expected_len);
    patcher
        .apply(old, Cursor::new(&mut target))
        .map_err(|source| {
            tracing::error!(error = %source, "failed to apply BSDIFF40 patch");
            PatchError::Apply { source }
        })?;
    Ok(target)
}

fn apply_bsdf2(
    old: &[u8],
    patch: &[u8],
    header: PatchHeader,
    expected_len: usize,
    control_alg: u8,
    diff_alg: u8,
    extra_alg: u8,
) -> crate::error::Result<Vec<u8>> {
    let control_len = usize_len(header.control_len, "slicing BSDF2 control section")?;
    let diff_len = usize_len(header.diff_len, "slicing BSDF2 diff section")?;
    let output_len = usize_len(header.output_len, "allocating BSDF2 output")?;
    if output_len != expected_len {
        tracing::error!(
            expected = expected_len,
            actual = output_len,
            "BSDF2 output length does not match expected length"
        );
        return Err(PatchError::OutputLengthMismatch {
            expected: expected_len,
            actual: output_len,
        }
        .into());
    }
    let control_start = HEADER_LEN;
    let control_end = control_start
        .checked_add(control_len)
        .ok_or(PatchError::LengthOverflow {
            context: "calculating BSDF2 control section end",
        })?;
    let diff_end = control_end
        .checked_add(diff_len)
        .ok_or(PatchError::LengthOverflow {
            context: "calculating BSDF2 diff section end",
        })?;

    if patch.len() < diff_end {
        tracing::error!(
            len = patch.len(),
            needed = diff_end,
            "BSDF2 patch is truncated"
        );
        return Err(PatchError::ShortPatch { len: patch.len() }.into());
    }

    let data_section_cap = expected_len
        .checked_add(1)
        .ok_or(PatchError::LengthOverflow {
            context: "calculating BSDF2 data section cap",
        })?;
    let control_section_cap =
        data_section_cap
            .checked_mul(24)
            .ok_or(PatchError::LengthOverflow {
                context: "calculating BSDF2 control section cap",
            })?;

    let control = decompress_section(
        "control",
        control_alg,
        &patch[control_start..control_end],
        control_section_cap,
    )?;
    let diff = decompress_section(
        "diff",
        diff_alg,
        &patch[control_end..diff_end],
        data_section_cap,
    )?;
    let extra = decompress_section("extra", extra_alg, &patch[diff_end..], data_section_cap)?;
    apply_decoded_sections(old, &control, &diff, &extra, output_len)
}

fn usize_len(value: u64, context: &'static str) -> Result<usize, PatchError> {
    usize::try_from(value).map_err(|_| PatchError::LengthOverflow { context })
}

fn decompress_section(
    section: &'static str,
    algorithm: u8,
    data: &[u8],
    cap: usize,
) -> crate::error::Result<Vec<u8>> {
    match algorithm {
        0 => {
            reject_section_too_large(section, cap, data.len())?;
            Ok(data.to_vec())
        }
        1 => {
            let mut decoder = bzip2::read::BzDecoder::new(data);
            read_capped_section(section, algorithm, &mut decoder, cap)
        }
        2 => {
            let mut decoder = brotli::Decompressor::new(data, 4096);
            read_capped_section(section, algorithm, &mut decoder, cap)
        }
        _ => {
            tracing::error!(algorithm, "unknown BSDF2 compression algorithm");
            Err(PatchError::UnknownCompression { algorithm }.into())
        }
    }
}

fn read_capped_section(
    section: &'static str,
    algorithm: u8,
    reader: &mut impl Read,
    cap: usize,
) -> crate::error::Result<Vec<u8>> {
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    let mut out = Vec::new();
    reader.take(limit).read_to_end(&mut out).map_err(|source| {
        tracing::error!(algorithm, error = %source, "failed to decompress BSDF2 section");
        PatchError::SectionDecompress { algorithm, source }
    })?;
    reject_section_too_large(section, cap, out.len())?;
    tracing::debug!(
        section,
        algorithm,
        len = out.len(),
        cap,
        "decoded BSDF2 section"
    );
    Ok(out)
}

fn reject_section_too_large(
    section: &'static str,
    cap: usize,
    actual: usize,
) -> Result<(), PatchError> {
    if actual > cap {
        tracing::error!(section, cap, actual, "BSDF2 section exceeds cap");
        return Err(PatchError::SectionTooLarge {
            section,
            cap,
            actual,
        });
    }
    Ok(())
}

fn apply_decoded_sections(
    old: &[u8],
    control: &[u8],
    diff: &[u8],
    extra: &[u8],
    output_len: usize,
) -> crate::error::Result<Vec<u8>> {
    if !control.len().is_multiple_of(24) {
        tracing::error!(
            len = control.len(),
            "BSDF2 control section has trailing bytes"
        );
        return Err(PatchError::CorruptControl.into());
    }

    let mut target = vec![0_u8; output_len];
    let mut old_pos = 0_i64;
    let mut new_pos = 0_usize;
    let mut diff_pos = 0_usize;
    let mut extra_pos = 0_usize;

    for chunk in control.chunks_exact(24) {
        let add_len = i64::from_le_bytes(chunk[0..8].try_into().expect("slice length"));
        let copy_len = i64::from_le_bytes(chunk[8..16].try_into().expect("slice length"));
        let seek_adjust = i64::from_le_bytes(chunk[16..24].try_into().expect("slice length"));
        if add_len < 0 || copy_len < 0 {
            tracing::error!(add_len, copy_len, "BSDF2 control length is negative");
            return Err(PatchError::NegativeControl { add_len, copy_len }.into());
        }
        let add_len = usize::try_from(add_len).map_err(|_| PatchError::LengthOverflow {
            context: "converting BSDF2 add length",
        })?;
        let copy_len = usize::try_from(copy_len).map_err(|_| PatchError::LengthOverflow {
            context: "converting BSDF2 copy length",
        })?;

        let new_add_end = new_pos
            .checked_add(add_len)
            .ok_or(PatchError::CorruptControl)?;
        let diff_end = diff_pos
            .checked_add(add_len)
            .ok_or(PatchError::CorruptControl)?;
        if new_add_end > output_len || diff_end > diff.len() {
            tracing::error!(new_pos, add_len, diff_pos, "BSDF2 add run exceeds buffers");
            return Err(PatchError::CorruptControl.into());
        }
        for i in 0..add_len {
            let old_byte = old_pos
                .checked_add(i as i64)
                .and_then(|pos| usize::try_from(pos).ok())
                .and_then(|pos| old.get(pos).copied())
                .unwrap_or(0);
            target[new_pos + i] = diff[diff_pos + i].wrapping_add(old_byte);
        }
        new_pos = new_add_end;
        diff_pos = diff_end;
        old_pos = old_pos
            .checked_add(add_len as i64)
            .ok_or(PatchError::CorruptControl)?;

        let new_copy_end = new_pos
            .checked_add(copy_len)
            .ok_or(PatchError::CorruptControl)?;
        let extra_end = extra_pos
            .checked_add(copy_len)
            .ok_or(PatchError::CorruptControl)?;
        if new_copy_end > output_len || extra_end > extra.len() {
            tracing::error!(
                new_pos,
                copy_len,
                extra_pos,
                "BSDF2 copy run exceeds buffers"
            );
            return Err(PatchError::CorruptControl.into());
        }
        target[new_pos..new_copy_end].copy_from_slice(&extra[extra_pos..extra_end]);
        new_pos = new_copy_end;
        extra_pos = extra_end;
        old_pos = old_pos
            .checked_add(seek_adjust)
            .ok_or(PatchError::CorruptControl)?;
    }

    if new_pos != output_len {
        tracing::error!(
            expected = output_len,
            actual = new_pos,
            "BSDF2 output length mismatch"
        );
        return Err(PatchError::OutputLengthMismatch {
            expected: output_len,
            actual: new_pos,
        }
        .into());
    }

    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bsdf2_patch(control: &[u8], diff: &[u8], extra: &[u8]) -> Vec<u8> {
        bsdf2_patch_with_algs(0, 0, 0, 4, control, diff, extra)
    }

    fn bsdf2_patch_with_algs(
        control_alg: u8,
        diff_alg: u8,
        extra_alg: u8,
        output_len: i64,
        control: &[u8],
        diff: &[u8],
        extra: &[u8],
    ) -> Vec<u8> {
        let mut patch = Vec::new();
        patch.extend_from_slice(b"BSDF2");
        patch.extend_from_slice(&[control_alg, diff_alg, extra_alg]);
        patch.extend_from_slice(&(control.len() as i64).to_le_bytes());
        patch.extend_from_slice(&(diff.len() as i64).to_le_bytes());
        patch.extend_from_slice(&output_len.to_le_bytes());
        patch.extend_from_slice(control);
        patch.extend_from_slice(diff);
        patch.extend_from_slice(extra);
        patch
    }

    fn simple_control() -> Vec<u8> {
        let mut control = Vec::new();
        control.extend_from_slice(&4_i64.to_le_bytes());
        control.extend_from_slice(&0_i64.to_le_bytes());
        control.extend_from_slice(&0_i64.to_le_bytes());
        control
    }

    fn bzip2_compress(data: &[u8]) -> Vec<u8> {
        let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        std::io::Write::write_all(&mut encoder, data).expect("write bzip2 data");
        encoder.finish().expect("finish bzip2 data")
    }

    fn brotli_compress(data: &[u8]) -> Vec<u8> {
        let mut compressed = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
            std::io::Write::write_all(&mut writer, data).expect("write brotli data");
        }
        compressed
    }

    #[test]
    fn rejects_short_patch() {
        let error = read_patch_header(b"BSDF2").expect_err("short patch fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::ShortPatch { len: 5 })
        ));
    }

    #[test]
    fn reads_classic_bsdiff40_output_len() {
        let mut patch = Vec::new();
        patch.extend_from_slice(b"BSDIFF40");
        patch.extend_from_slice(&0_i64.to_le_bytes());
        patch.extend_from_slice(&0_i64.to_le_bytes());
        patch.extend_from_slice(&4_i64.to_le_bytes());

        let parsed = read_patch_header(&patch).expect("header parses");

        assert_eq!(parsed.output_len, 4);
        assert_eq!(parsed.format, PatchFormat::Bsdiff40);
    }

    #[test]
    fn applies_simple_bsdf2_uncompressed_patch() {
        let control = simple_control();
        let patch = bsdf2_patch(&control, &[1, 1, 1, 1], b"");

        let output = apply_patch(b"abcd", &patch).expect("patch applies");

        assert_eq!(output, b"bcde");
    }

    #[test]
    fn rejects_bsdf2_output_len_mismatch_before_applying() {
        let control = simple_control();
        let patch = bsdf2_patch_with_algs(0, 0, 0, 5, &control, &[1, 1, 1, 1], b"");

        let error = apply_patch_with_expected_len(b"abcd", &patch, 4)
            .expect_err("expected length mismatch fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::OutputLengthMismatch {
                expected: 4,
                actual: 5,
            })
        ));
    }

    #[test]
    fn rejects_raw_bsdf2_section_that_exceeds_cap() {
        let control = simple_control();
        let patch = bsdf2_patch_with_algs(0, 0, 0, 4, &control, &[1, 1, 1, 1, 1, 1], b"");

        let error =
            apply_patch_with_expected_len(b"abcd", &patch, 4).expect_err("raw section cap fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::SectionTooLarge {
                section: "diff",
                cap: 5,
                actual: 6,
            })
        ));
    }

    #[test]
    fn rejects_compressed_bsdf2_section_that_exceeds_cap() {
        let control = simple_control();
        let diff = bzip2_compress(&[1, 1, 1, 1, 1, 1]);
        let patch = bsdf2_patch_with_algs(0, 1, 0, 4, &control, &diff, b"");

        let error = apply_patch_with_expected_len(b"abcd", &patch, 4)
            .expect_err("compressed section cap fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::SectionTooLarge {
                section: "diff",
                cap: 5,
                actual: 6,
            })
        ));
    }

    #[test]
    fn applies_bsdf2_patch_with_bzip2_compressed_sections() {
        let control = bzip2_compress(&simple_control());
        let diff = bzip2_compress(&[1, 1, 1, 1]);
        let extra = bzip2_compress(b"");
        let patch = bsdf2_patch_with_algs(1, 1, 1, 4, &control, &diff, &extra);

        let output = apply_patch(b"abcd", &patch).expect("bzip2 patch applies");

        assert_eq!(output, b"bcde");
    }

    #[test]
    fn applies_bsdf2_patch_with_brotli_compressed_sections() {
        let control = brotli_compress(&simple_control());
        let diff = brotli_compress(&[1, 1, 1, 1]);
        let extra = brotli_compress(b"");
        let patch = bsdf2_patch_with_algs(2, 2, 2, 4, &control, &diff, &extra);

        let output = apply_patch(b"abcd", &patch).expect("brotli patch applies");

        assert_eq!(output, b"bcde");
    }

    #[test]
    fn rejects_bad_magic() {
        let mut patch = Vec::new();
        patch.extend_from_slice(b"NOTPATCH");
        patch.extend_from_slice(&0_i64.to_le_bytes());
        patch.extend_from_slice(&0_i64.to_le_bytes());
        patch.extend_from_slice(&0_i64.to_le_bytes());

        let error = read_patch_header(&patch).expect_err("bad magic fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::BadMagic)
        ));
    }

    #[test]
    fn rejects_negative_header_lengths() {
        let mut patch = Vec::new();
        patch.extend_from_slice(b"BSDF2\0\0\0");
        patch.extend_from_slice(&(-1_i64).to_le_bytes());
        patch.extend_from_slice(&2_i64.to_le_bytes());
        patch.extend_from_slice(&3_i64.to_le_bytes());

        let error = read_patch_header(&patch).expect_err("negative length fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::NegativeLength {
                control_len: -1,
                diff_len: 2,
                output_len: 3,
            })
        ));
    }

    #[test]
    fn rejects_negative_control_lengths() {
        let mut control = Vec::new();
        control.extend_from_slice(&(-1_i64).to_le_bytes());
        control.extend_from_slice(&0_i64.to_le_bytes());
        control.extend_from_slice(&0_i64.to_le_bytes());
        let patch = bsdf2_patch(&control, b"", b"");

        let error = apply_patch(b"abcd", &patch).expect_err("negative control fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::NegativeControl {
                add_len: -1,
                copy_len: 0,
            })
        ));
    }

    #[test]
    fn rejects_corrupt_compressed_section_with_typed_error() {
        let patch = bsdf2_patch_with_algs(1, 0, 0, 0, b"not bzip2", b"", b"");

        let error = apply_patch(b"", &patch).expect_err("section decompression fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::SectionDecompress {
                algorithm: 1,
                ..
            })
        ));
    }

    #[test]
    fn rejects_output_length_mismatch() {
        let patch = bsdf2_patch_with_algs(0, 0, 0, 4, b"", b"", b"");

        let error = apply_patch(b"abcd", &patch).expect_err("output mismatch fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::OutputLengthMismatch {
                expected: 4,
                actual: 0,
            })
        ));
    }

    #[test]
    fn rejects_unknown_bsdf2_compression() {
        let mut patch = Vec::new();
        patch.extend_from_slice(b"BSDF2");
        patch.extend_from_slice(&[3, 0, 0]);
        patch.extend_from_slice(&0_i64.to_le_bytes());
        patch.extend_from_slice(&0_i64.to_le_bytes());
        patch.extend_from_slice(&0_i64.to_le_bytes());

        let error = apply_patch(b"", &patch).expect_err("unknown compression fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::UnknownCompression {
                algorithm: 3
            })
        ));
    }

    #[test]
    fn rejects_corrupt_control_length_mismatch() {
        let control = simple_control();
        let patch = bsdf2_patch(&control, &[1, 1], b"");

        let error = apply_patch(b"abcd", &patch).expect_err("corrupt control fails");

        assert!(matches!(
            error,
            crate::error::Error::Patch(crate::error::PatchError::CorruptControl)
        ));
    }
}
