use std::fs::File;
use std::io::{Seek, SeekFrom, Write};

use crate::error::OperationError;
use crate::proto::chromeos_update_engine::Extent;

const ZERO_CHUNK_SIZE: usize = 1024 * 1024;

pub fn extent_len(extent: &Extent, block_size: u32) -> u64 {
    extent
        .num_blocks
        .unwrap_or(0)
        .saturating_mul(u64::from(block_size))
}

pub fn extent_offset(extent: &Extent, block_size: u32) -> u64 {
    extent
        .start_block
        .unwrap_or(0)
        .saturating_mul(u64::from(block_size))
}

pub fn write_extents(
    file: &mut File,
    extents: &[Extent],
    block_size: u32,
    data: &[u8],
) -> crate::error::Result<()> {
    let expected = checked_extents_len(extents, block_size)?;
    let actual = data.len() as u64;
    if expected != actual {
        tracing::error!(expected, actual, "extent data length mismatch");
        return Err(OperationError::ExtentLengthMismatch { expected, actual }.into());
    }

    let mut data_offset = 0_usize;
    for extent in extents {
        let len = checked_extent_len(extent, block_size)? as usize;
        if is_sparse_hole(extent) {
            tracing::debug!(len, "skipping sparse hole extent");
            data_offset += len;
            continue;
        }

        let offset = checked_extent_offset(extent, block_size)?;
        tracing::debug!(offset, len, "writing extent");
        file.seek(SeekFrom::Start(offset))
            .map_err(|source| crate::error::Error::Io {
                context: "seeking output file",
                source,
            })?;
        file.write_all(&data[data_offset..data_offset + len])
            .map_err(|source| crate::error::Error::Io {
                context: "writing output file extent",
                source,
            })?;
        data_offset += len;
    }

    Ok(())
}

pub(crate) fn write_zero_extents(
    file: &mut File,
    extents: &[Extent],
    block_size: u32,
) -> crate::error::Result<()> {
    let zeros = vec![0; ZERO_CHUNK_SIZE];
    for extent in extents {
        let mut remaining = checked_extent_len(extent, block_size)?;
        if is_sparse_hole(extent) {
            tracing::debug!(len = remaining, "skipping sparse zero hole extent");
            continue;
        }

        let offset = checked_extent_offset(extent, block_size)?;
        tracing::debug!(offset, len = remaining, "writing zero extent");
        file.seek(SeekFrom::Start(offset))
            .map_err(|source| crate::error::Error::Io {
                context: "seeking output file",
                source,
            })?;
        while remaining > 0 {
            let chunk_len = remaining.min(ZERO_CHUNK_SIZE as u64) as usize;
            file.write_all(&zeros[..chunk_len])
                .map_err(|source| crate::error::Error::Io {
                    context: "writing output file zero extent",
                    source,
                })?;
            remaining -= chunk_len as u64;
        }
    }

    Ok(())
}

pub(crate) fn checked_extent_len(
    extent: &Extent,
    block_size: u32,
) -> std::result::Result<u64, OperationError> {
    checked_block_product(
        extent,
        extent.num_blocks.unwrap_or(0),
        block_size,
        "calculating extent length",
    )
}

pub(crate) fn checked_extent_offset(
    extent: &Extent,
    block_size: u32,
) -> std::result::Result<u64, OperationError> {
    checked_block_product(
        extent,
        extent.start_block.unwrap_or(0),
        block_size,
        "calculating extent offset",
    )
}

pub(crate) fn checked_extents_len(
    extents: &[Extent],
    block_size: u32,
) -> std::result::Result<u64, OperationError> {
    extents.iter().try_fold(0_u64, |total, extent| {
        let len = checked_extent_len(extent, block_size)?;
        total
            .checked_add(len)
            .ok_or_else(|| OperationError::ExtentOverflow {
                context: "summing extent lengths",
                start_block: extent.start_block.unwrap_or(0),
                num_blocks: extent.num_blocks.unwrap_or(0),
                block_size,
            })
    })
}

fn is_sparse_hole(extent: &Extent) -> bool {
    extent.start_block == Some(u64::MAX)
}

fn checked_block_product(
    extent: &Extent,
    blocks: u64,
    block_size: u32,
    context: &'static str,
) -> std::result::Result<u64, OperationError> {
    blocks
        .checked_mul(u64::from(block_size))
        .ok_or_else(|| OperationError::ExtentOverflow {
            context,
            start_block: extent.start_block.unwrap_or(0),
            num_blocks: extent.num_blocks.unwrap_or(0),
            block_size,
        })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek, SeekFrom};

    use crate::proto::chromeos_update_engine::Extent;

    #[test]
    fn write_extents_writes_data_across_non_contiguous_extents() {
        let temp = tempfile::tempfile().expect("create temp file");
        temp.set_len(16).expect("size temp file");
        let mut file = temp;
        let extents = [
            Extent {
                start_block: Some(1),
                num_blocks: Some(1),
            },
            Extent {
                start_block: Some(3),
                num_blocks: Some(1),
            },
        ];

        super::write_extents(&mut file, &extents, 4, b"aaaabbbb").expect("write extents");

        file.seek(SeekFrom::Start(0)).expect("seek temp file");
        let mut actual = Vec::new();
        file.read_to_end(&mut actual).expect("read temp file");
        assert_eq!(&actual, b"\0\0\0\0aaaa\0\0\0\0bbbb");
    }

    #[test]
    fn write_extents_rejects_data_length_mismatch() {
        let mut file = tempfile::tempfile().expect("create temp file");
        let extents = [Extent {
            start_block: Some(0),
            num_blocks: Some(2),
        }];

        let error = super::write_extents(&mut file, &extents, 4, b"short").unwrap_err();

        assert!(matches!(
            error,
            crate::error::Error::Operation(crate::error::OperationError::ExtentLengthMismatch {
                expected: 8,
                actual: 5
            })
        ));
    }

    #[test]
    fn write_extents_skips_sparse_holes_but_advances_input_cursor() {
        let mut file = tempfile::tempfile().expect("create temp file");
        let extents = [
            Extent {
                start_block: Some(u64::MAX),
                num_blocks: Some(1),
            },
            Extent {
                start_block: Some(2),
                num_blocks: Some(1),
            },
        ];

        super::write_extents(&mut file, &extents, 4, b"holedata").expect("write extents");

        assert_eq!(file.metadata().expect("read metadata").len(), 12);
        file.seek(SeekFrom::Start(0)).expect("seek temp file");
        let mut actual = Vec::new();
        file.read_to_end(&mut actual).expect("read temp file");
        assert_eq!(&actual, b"\0\0\0\0\0\0\0\0data");
    }

    #[test]
    fn public_extent_helpers_do_not_panic_on_overflow() {
        let extent = Extent {
            start_block: Some(u64::MAX - 1),
            num_blocks: Some(u64::MAX - 1),
        };

        let len = std::panic::catch_unwind(|| super::extent_len(&extent, 4096));
        let offset = std::panic::catch_unwind(|| super::extent_offset(&extent, 4096));

        assert_eq!(len.expect("extent_len should not panic"), u64::MAX);
        assert_eq!(offset.expect("extent_offset should not panic"), u64::MAX);
    }

    #[test]
    fn checked_extents_len_reports_overflow() {
        let extents = [
            Extent {
                start_block: Some(0),
                num_blocks: Some(u64::MAX),
            },
            Extent {
                start_block: Some(1),
                num_blocks: Some(1),
            },
        ];

        let error = super::checked_extents_len(&extents, 1).unwrap_err();

        assert!(matches!(
            error,
            crate::error::OperationError::ExtentOverflow {
                context: "summing extent lengths",
                ..
            }
        ));
    }
}
