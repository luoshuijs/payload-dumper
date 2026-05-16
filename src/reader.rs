use std::fs::File;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::FileExt;

#[cfg(windows)]
use std::os::windows::fs::FileExt;

use reqwest::header::{HeaderMap, HeaderValue};

pub trait ReadAt: Send + Sync {
    fn len(&self) -> crate::error::Result<u64>;

    fn is_empty(&self) -> crate::error::Result<bool> {
        Ok(self.len()? == 0)
    }

    fn read_at(&self, offset: u64, len: usize) -> crate::error::Result<Vec<u8>>;
}

pub struct LocalFileReader {
    file: File,
    len: u64,
}

impl LocalFileReader {
    pub fn open(path: impl AsRef<Path>) -> crate::error::Result<Self> {
        let file = File::open(path.as_ref()).map_err(|source| crate::error::Error::Io {
            context: "opening input file",
            source,
        })?;
        let len = file
            .metadata()
            .map_err(|source| crate::error::Error::Io {
                context: "reading input file metadata",
                source,
            })?
            .len();
        tracing::info!(path = %path.as_ref().display(), len, "opened local input file");
        Ok(Self { file, len })
    }
}

impl ReadAt for LocalFileReader {
    fn len(&self) -> crate::error::Result<u64> {
        Ok(self.len)
    }

    fn read_at(&self, offset: u64, len: usize) -> crate::error::Result<Vec<u8>> {
        tracing::debug!(offset, len, "reading local range");
        let mut buf = vec![0; len];
        let actual = read_exact_at(&self.file, offset, &mut buf)?;
        if actual != len {
            tracing::error!(offset, requested = len, read = actual, "short local read");
            return Err(crate::error::Error::ShortRead {
                offset,
                expected: len,
                actual,
            });
        }
        Ok(buf)
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, mut offset: u64, buf: &mut [u8]) -> crate::error::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let read =
            file.read_at(&mut buf[total..], offset)
                .map_err(|source| crate::error::Error::Io {
                    context: "reading input file at offset",
                    source,
                })?;
        if read == 0 {
            break;
        }
        total += read;
        offset = offset.saturating_add(read as u64);
    }
    Ok(total)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut offset: u64, buf: &mut [u8]) -> crate::error::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let read = file
            .seek_read(&mut buf[total..], offset)
            .map_err(|source| crate::error::Error::Io {
                context: "reading input file at offset",
                source,
            })?;
        if read == 0 {
            break;
        }
        total += read;
        offset = offset.saturating_add(read as u64);
    }
    Ok(total)
}

pub struct HttpRangeReader {
    client: reqwest::blocking::Client,
    url: String,
    len: u64,
}

impl HttpRangeReader {
    pub fn open(url: String, headers: &[(String, String)]) -> crate::error::Result<Self> {
        let mut defaults = reqwest::header::HeaderMap::new();
        for (key, value) in headers {
            let name =
                reqwest::header::HeaderName::from_bytes(key.as_bytes()).map_err(|error| {
                    crate::error::Error::InvalidHttpHeaderName {
                        name: key.clone(),
                        source: error,
                    }
                })?;
            let value = reqwest::header::HeaderValue::from_str(value).map_err(|error| {
                crate::error::Error::InvalidHttpHeaderValue {
                    name: key.clone(),
                    source: error,
                }
            })?;
            defaults.insert(name, value);
        }

        let client = reqwest::blocking::Client::builder()
            .default_headers(defaults)
            .build()
            .map_err(|source| crate::error::Error::Http {
                context: "building HTTP client",
                source,
            })?;
        let response = client
            .head(&url)
            .send()
            .map_err(|source| crate::error::Error::Http {
                context: "requesting HTTP metadata",
                source,
            })?
            .error_for_status()
            .map_err(|source| crate::error::Error::Http {
                context: "requesting HTTP metadata",
                source,
            })?;
        validate_accept_ranges(response.headers(), &url)?;
        let len = required_content_length(response.headers(), "reading HTTP metadata")?;

        tracing::info!(url, len, "opened HTTP range input");
        Ok(Self { client, url, len })
    }
}

impl ReadAt for HttpRangeReader {
    fn len(&self) -> crate::error::Result<u64> {
        Ok(self.len)
    }

    fn read_at(&self, offset: u64, len: usize) -> crate::error::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }

        let end = checked_range_end(offset, len)?;
        tracing::debug!(url = %self.url, offset, end, len, "reading HTTP range");
        let response = self
            .client
            .get(&self.url)
            .header(reqwest::header::RANGE, format!("bytes={offset}-{end}"))
            .send()
            .map_err(|source| crate::error::Error::Http {
                context: "requesting HTTP range",
                source,
            })?;
        validate_http_range_status(response.status())?;
        validate_content_range(
            required_header(
                response.headers(),
                reqwest::header::CONTENT_RANGE,
                reqwest::header::CONTENT_RANGE.as_str(),
                "validating HTTP range response",
            )?,
            offset,
            end,
            Some(self.len),
        )?;
        if let Some(value) = response.headers().get(reqwest::header::CONTENT_LENGTH) {
            let response_len = content_length(value, "validating HTTP range response")?;
            if response_len != len as u64 {
                return Err(crate::error::Error::ContentLengthMismatch {
                    expected: len as u64,
                    actual: response_len,
                });
            }
        }
        let bytes = response
            .bytes()
            .map_err(|source| crate::error::Error::Http {
                context: "reading HTTP range body",
                source,
            })?;
        if bytes.len() != len {
            tracing::error!(
                offset,
                requested = len,
                read = bytes.len(),
                "short HTTP read"
            );
            return Err(crate::error::Error::ShortRead {
                offset,
                expected: len,
                actual: bytes.len(),
            });
        }
        Ok(bytes.to_vec())
    }
}

fn checked_range_end(offset: u64, len: usize) -> crate::error::Result<u64> {
    if len == 0 {
        return Ok(offset);
    }

    offset
        .checked_add(len as u64 - 1)
        .ok_or(crate::error::Error::HttpRangeOverflow { offset, len })
}

fn required_header<'a>(
    headers: &'a HeaderMap,
    name: reqwest::header::HeaderName,
    header: &'static str,
    context: &'static str,
) -> crate::error::Result<&'a HeaderValue> {
    headers
        .get(&name)
        .ok_or(crate::error::Error::MissingHttpHeader { header, context })
}

fn required_content_length(
    headers: &HeaderMap,
    context: &'static str,
) -> crate::error::Result<u64> {
    content_length(
        required_header(
            headers,
            reqwest::header::CONTENT_LENGTH,
            reqwest::header::CONTENT_LENGTH.as_str(),
            context,
        )?,
        context,
    )
}

fn content_length(value: &HeaderValue, context: &'static str) -> crate::error::Result<u64> {
    let value = value
        .to_str()
        .map_err(|source| crate::error::Error::InvalidHttpHeaderUtf8 {
            header: reqwest::header::CONTENT_LENGTH.as_str(),
            context,
            source,
        })?;
    value
        .parse::<u64>()
        .map_err(|source| crate::error::Error::InvalidContentLength {
            value: value.to_owned(),
            context,
            source,
        })
}

fn validate_accept_ranges(headers: &HeaderMap, url: &str) -> crate::error::Result<()> {
    let Some(value) = headers.get(reqwest::header::ACCEPT_RANGES) else {
        tracing::warn!(
            url,
            "HEAD response omitted Accept-Ranges; relying on GET 206 validation"
        );
        return Ok(());
    };
    let value = value
        .to_str()
        .map_err(|source| crate::error::Error::InvalidHttpHeaderUtf8 {
            header: reqwest::header::ACCEPT_RANGES.as_str(),
            context: "checking byte range support",
            source,
        })?;
    if value.eq_ignore_ascii_case("bytes") {
        return Ok(());
    }

    tracing::error!(
        url,
        accept_ranges = value,
        "remote explicitly rejected byte ranges"
    );
    Err(crate::error::Error::HttpRangesUnsupported {
        url: url.to_owned(),
    })
}

fn validate_http_range_status(status: reqwest::StatusCode) -> crate::error::Result<()> {
    if status == reqwest::StatusCode::PARTIAL_CONTENT {
        return Ok(());
    }

    tracing::error!(status = %status, "HTTP range request did not return 206");
    Err(crate::error::Error::HttpStatusMismatch {
        actual: status,
        expected: reqwest::StatusCode::PARTIAL_CONTENT,
    })
}

fn validate_content_range(
    value: &HeaderValue,
    expected_start: u64,
    expected_end: u64,
    expected_total: Option<u64>,
) -> crate::error::Result<()> {
    let value = value
        .to_str()
        .map_err(|source| crate::error::Error::InvalidHttpHeaderUtf8 {
            header: reqwest::header::CONTENT_RANGE.as_str(),
            context: "validating HTTP range response",
            source,
        })?;
    let range =
        value
            .strip_prefix("bytes ")
            .ok_or_else(|| crate::error::Error::InvalidContentRange {
                value: value.to_owned(),
                reason: "missing bytes unit",
            })?;
    let (range, total) =
        range
            .split_once('/')
            .ok_or_else(|| crate::error::Error::InvalidContentRange {
                value: value.to_owned(),
                reason: "missing total separator",
            })?;
    let (start, end) =
        range
            .split_once('-')
            .ok_or_else(|| crate::error::Error::InvalidContentRange {
                value: value.to_owned(),
                reason: "missing range separator",
            })?;
    let start =
        start
            .parse::<u64>()
            .map_err(|source| crate::error::Error::InvalidContentRangeNumber {
                value: value.to_owned(),
                field: "start",
                source,
            })?;
    let end =
        end.parse::<u64>()
            .map_err(|source| crate::error::Error::InvalidContentRangeNumber {
                value: value.to_owned(),
                field: "end",
                source,
            })?;
    let total = if total == "*" {
        None
    } else {
        Some(total.parse::<u64>().map_err(|source| {
            crate::error::Error::InvalidContentRangeNumber {
                value: value.to_owned(),
                field: "total",
                source,
            }
        })?)
    };

    if start > end {
        return Err(crate::error::Error::InvalidContentRange {
            value: value.to_owned(),
            reason: "range start is after range end",
        });
    }
    if total.is_some_and(|total| end >= total) {
        return Err(crate::error::Error::InvalidContentRange {
            value: value.to_owned(),
            reason: "range end is outside total length",
        });
    }

    if start != expected_start
        || end != expected_end
        || expected_total.is_some_and(|expected| total != Some(expected))
    {
        return Err(crate::error::Error::ContentRangeMismatch {
            value: value.to_owned(),
            actual_start: start,
            actual_end: end,
            actual_total: total,
            expected_start,
            expected_end,
            expected_total,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn reads_exact_local_range() {
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(b"0123456789abcdef").expect("write fixture");
        let reader = LocalFileReader::open(file.path()).expect("reader opens");

        assert_eq!(reader.len().expect("len"), 16);
        assert_eq!(reader.read_at(4, 4).expect("range"), b"4567");
    }

    #[test]
    fn local_reads_are_positional_and_do_not_advance_shared_cursor() {
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(b"0123456789abcdef").expect("write fixture");
        let reader = LocalFileReader::open(file.path()).expect("reader opens");

        assert_eq!(reader.read_at(8, 4).expect("first range"), b"89ab");
        assert_eq!(reader.read_at(2, 4).expect("second range"), b"2345");
        assert_eq!(reader.read_at(8, 4).expect("repeat first range"), b"89ab");
    }

    #[test]
    fn short_read_is_error() {
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(b"abc").expect("write fixture");
        let reader = LocalFileReader::open(file.path()).expect("reader opens");

        let error = reader.read_at(2, 4).expect_err("short read fails");
        assert!(format!("{error}").contains("short read"));
    }

    #[test]
    fn checked_range_end_rejects_overflow() {
        let error = checked_range_end(u64::MAX, 2).expect_err("overflow fails");

        assert!(matches!(
            error,
            crate::error::Error::HttpRangeOverflow { .. }
        ));
    }

    #[test]
    fn content_range_validation_accepts_matching_range() {
        let value = reqwest::header::HeaderValue::from_static("bytes 4-7/16");

        validate_content_range(&value, 4, 7, Some(16)).expect("range matches");
    }

    #[test]
    fn content_range_validation_rejects_mismatched_start() {
        let value = reqwest::header::HeaderValue::from_static("bytes 5-7/16");
        let error = validate_content_range(&value, 4, 7, Some(16)).expect_err("range mismatch");

        assert!(matches!(
            error,
            crate::error::Error::ContentRangeMismatch { .. }
        ));
    }

    #[test]
    fn content_range_parse_error_preserves_source() {
        let value = reqwest::header::HeaderValue::from_static("bytes nope-7/16");
        let error = validate_content_range(&value, 4, 7, Some(16)).expect_err("parse fails");

        assert!(matches!(
            error,
            crate::error::Error::InvalidContentRangeNumber { field: "start", .. }
        ));
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn content_range_validation_rejects_end_at_or_after_total() {
        let value = reqwest::header::HeaderValue::from_static("bytes 10-20/15");
        let error = validate_content_range(&value, 10, 20, Some(15)).expect_err("range invalid");

        assert!(matches!(
            error,
            crate::error::Error::InvalidContentRange { .. }
        ));
    }

    #[test]
    fn accept_ranges_validation_accepts_missing_header() {
        let headers = HeaderMap::new();

        validate_accept_ranges(&headers, "https://example.test/payload.bin")
            .expect("missing Accept-Ranges is tolerated");
    }

    #[test]
    fn accept_ranges_validation_accepts_bytes_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::ACCEPT_RANGES,
            HeaderValue::from_static("Bytes"),
        );

        validate_accept_ranges(&headers, "https://example.test/payload.bin")
            .expect("mixed-case bytes is accepted");
    }

    #[test]
    fn accept_ranges_validation_rejects_explicit_non_bytes() {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::ACCEPT_RANGES,
            HeaderValue::from_static("none"),
        );

        let error = validate_accept_ranges(&headers, "https://example.test/payload.bin")
            .expect_err("non-bytes Accept-Ranges fails");

        assert!(matches!(
            error,
            crate::error::Error::HttpRangesUnsupported { .. }
        ));
    }

    #[test]
    fn http_range_status_validation_rejects_non_206_response() {
        let error =
            validate_http_range_status(reqwest::StatusCode::OK).expect_err("non-206 status fails");

        assert!(matches!(
            error,
            crate::error::Error::HttpStatusMismatch {
                actual,
                expected,
            } if actual == reqwest::StatusCode::OK
                && expected == reqwest::StatusCode::PARTIAL_CONTENT
        ));
    }
}
