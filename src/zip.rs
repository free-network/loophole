//! Minimal ZIP writer for exporting several Markdown files in one archive.
//!
//! Entries are stored uncompressed (`STORE`, method 0): Markdown finding
//! exports are small text files and storing them avoids pulling in a full
//! archiver dependency. The writer emits the standard local file headers,
//! central directory and end-of-central-directory record, with UTF-8 names and
//! Unix file permissions, so the result is readable by `unzip`, Python's
//! `zipfile`, Finder/Explorer and every other ZIP implementation.
//!
//! Output is deterministic for a given entry list and timestamp: no extra
//! fields, no data descriptors, stable entry order.

use chrono::{DateTime, Datelike, Timelike, Utc};
use flate2::Crc;

const LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const CENTRAL_DIRECTORY_HEADER: u32 = 0x0201_4b50;
const END_OF_CENTRAL_DIRECTORY: u32 = 0x0605_4b50;
const VERSION_NEEDED: u16 = 20;
/// UTF-8 file names (general purpose bit 11).
const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORE: u16 = 0;
/// Unix regular file `0644`, stored in the high 16 bits of external attributes.
const EXTERNAL_ATTR_FILE: u32 = 0o100_644 << 16;
/// "Made by" Unix (3), spec version 3.0.
const VERSION_MADE_BY: u16 = (3 << 8) | 30;

/// One file inside a ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    /// File name; must be relative, non-empty and free of NUL bytes.
    pub name: String,
    /// Raw file bytes.
    pub data: Vec<u8>,
}

/// CRC-32 (IEEE 802.3, polynomial `0xEDB88320`) used by ZIP.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum()
}

/// MS-DOS date and time words for the timestamp (UTC). Dates outside the DOS
/// range (1980–2107) are clamped; zero is not a valid DOS date.
fn dos_date_time(modified: &DateTime<Utc>) -> (u16, u16) {
    let year = modified.year().clamp(1980, 2107) as u16;
    let date = ((year - 1980) << 9) | ((modified.month() as u16) << 5) | modified.day() as u16;
    let time = ((modified.hour() as u16) << 11)
        | ((modified.minute() as u16) << 5)
        | ((modified.second() as u16) / 2);
    (time, date)
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Build a ZIP archive with `STORE` entries, in the order given.
///
/// Panics if the archive exceeds ZIP32 limits (65,535 entries, 4 GiB per entry
/// or archive) or if an entry name is empty, absolute, or contains NUL. Export
/// callers cap the number of findings well below those limits.
pub fn store_zip(entries: &[ZipEntry], modified: &DateTime<Utc>) -> Vec<u8> {
    assert!(entries.len() <= u16::MAX as usize, "too many ZIP entries");
    let (time, date) = dos_date_time(modified);
    let mut out = Vec::new();
    let mut central = Vec::new();

    for entry in entries {
        assert!(!entry.name.is_empty(), "ZIP entry name must not be empty");
        assert!(
            !entry.name.starts_with('/') && !entry.name.contains('\0'),
            "ZIP entry name must be relative and NUL-free: {:?}",
            entry.name
        );
        let name = entry.name.as_bytes();
        assert!(name.len() <= u16::MAX as usize, "ZIP entry name too long");
        assert!(entry.data.len() <= u32::MAX as usize, "ZIP entry too large");
        let offset = out.len();
        assert!(offset <= u32::MAX as usize, "ZIP archive too large");
        let crc = crc32(&entry.data);
        let size = entry.data.len() as u32;

        // Local file header.
        push_u32(&mut out, LOCAL_FILE_HEADER);
        push_u16(&mut out, VERSION_NEEDED);
        push_u16(&mut out, FLAG_UTF8);
        push_u16(&mut out, METHOD_STORE);
        push_u16(&mut out, time);
        push_u16(&mut out, date);
        push_u32(&mut out, crc);
        push_u32(&mut out, size);
        push_u32(&mut out, size);
        push_u16(&mut out, name.len() as u16);
        push_u16(&mut out, 0); // extra field length
        out.extend_from_slice(name);
        out.extend_from_slice(&entry.data);

        // Central directory header.
        push_u32(&mut central, CENTRAL_DIRECTORY_HEADER);
        push_u16(&mut central, VERSION_MADE_BY);
        push_u16(&mut central, VERSION_NEEDED);
        push_u16(&mut central, FLAG_UTF8);
        push_u16(&mut central, METHOD_STORE);
        push_u16(&mut central, time);
        push_u16(&mut central, date);
        push_u32(&mut central, crc);
        push_u32(&mut central, size);
        push_u32(&mut central, size);
        push_u16(&mut central, name.len() as u16);
        push_u16(&mut central, 0); // extra field length
        push_u16(&mut central, 0); // file comment length
        push_u16(&mut central, 0); // disk number start
        push_u16(&mut central, 0); // internal attributes
        push_u32(&mut central, EXTERNAL_ATTR_FILE);
        push_u32(&mut central, offset as u32);
        central.extend_from_slice(name);
    }

    let central_offset = out.len();
    assert!(central_offset <= u32::MAX as usize, "ZIP archive too large");
    let central_size = central.len();
    assert!(
        central_size <= u32::MAX as usize,
        "ZIP central directory too large"
    );
    out.extend_from_slice(&central);

    // End of central directory record.
    push_u32(&mut out, END_OF_CENTRAL_DIRECTORY);
    push_u16(&mut out, 0); // number of this disk
    push_u16(&mut out, 0); // disk with central directory
    push_u16(&mut out, entries.len() as u16);
    push_u16(&mut out, entries.len() as u16);
    push_u32(&mut out, central_size as u32);
    push_u32(&mut out, central_offset as u32);
    push_u16(&mut out, 0); // archive comment length
    out
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct ParsedZipEntry {
    pub name: String,
    pub crc: u32,
    pub data: Vec<u8>,
    pub offset: u32,
}

/// Test-only ZIP reader that validates and returns `STORE` entries.
#[cfg(test)]
pub(crate) fn parse_store_zip(zip: &[u8]) -> Vec<ParsedZipEntry> {
    // Read the EOCD from the end (no archive comment).
    assert!(zip.len() >= 22, "archive too short for an EOCD record");
    let eocd = zip.len() - 22;
    assert_eq!(
        u32::from_le_bytes(zip[eocd..eocd + 4].try_into().unwrap()),
        END_OF_CENTRAL_DIRECTORY
    );
    let disk_entries = u16::from_le_bytes(zip[eocd + 8..eocd + 10].try_into().unwrap());
    let total = u16::from_le_bytes(zip[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    assert_eq!(disk_entries as usize, total);
    let cd_size = u32::from_le_bytes(zip[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
    let cd_offset = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    assert_eq!(cd_offset + cd_size, eocd);
    let mut entries = Vec::new();
    let mut p = cd_offset;
    for _ in 0..total {
        assert_eq!(
            u32::from_le_bytes(zip[p..p + 4].try_into().unwrap()),
            CENTRAL_DIRECTORY_HEADER
        );
        let method = u16::from_le_bytes(zip[p + 10..p + 12].try_into().unwrap());
        assert_eq!(method, METHOD_STORE);
        let crc = u32::from_le_bytes(zip[p + 16..p + 20].try_into().unwrap());
        let csize = u32::from_le_bytes(zip[p + 20..p + 24].try_into().unwrap()) as usize;
        let usize_ = u32::from_le_bytes(zip[p + 24..p + 28].try_into().unwrap()) as usize;
        assert_eq!(csize, usize_, "STORE sizes must match");
        let name_len = u16::from_le_bytes(zip[p + 28..p + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(zip[p + 30..p + 32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(zip[p + 32..p + 34].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(zip[p + 42..p + 46].try_into().unwrap()) as usize;
        let name = String::from_utf8(zip[p + 46..p + 46 + name_len].to_vec()).unwrap();
        p += 46 + name_len + extra_len + comment_len;

        // Follow the local header to the data.
        assert_eq!(
            u32::from_le_bytes(zip[offset..offset + 4].try_into().unwrap()),
            LOCAL_FILE_HEADER
        );
        let l_method = u16::from_le_bytes(zip[offset + 8..offset + 10].try_into().unwrap());
        let l_crc = u32::from_le_bytes(zip[offset + 14..offset + 18].try_into().unwrap());
        let l_csize =
            u32::from_le_bytes(zip[offset + 18..offset + 22].try_into().unwrap()) as usize;
        let l_usize =
            u32::from_le_bytes(zip[offset + 22..offset + 26].try_into().unwrap()) as usize;
        let l_name_len =
            u16::from_le_bytes(zip[offset + 26..offset + 28].try_into().unwrap()) as usize;
        let l_extra_len =
            u16::from_le_bytes(zip[offset + 28..offset + 30].try_into().unwrap()) as usize;
        assert_eq!(l_method, METHOD_STORE);
        assert_eq!(l_crc, crc);
        assert_eq!(l_csize, csize);
        assert_eq!(l_usize, usize_);
        let data_start = offset + 30 + l_name_len + l_extra_len;
        let data = zip[data_start..data_start + csize].to_vec();
        assert_eq!(crc32(&data), crc, "stored CRC must match content");
        entries.push(ParsedZipEntry {
            name,
            crc,
            data,
            offset: offset as u32,
        });
    }
    assert_eq!(p, eocd);
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn stores_entries_with_crc_names_and_structure() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 26, 21, 5, 7).unwrap();
        let entries = vec![
            ZipEntry {
                name: "FDA-C-04.md".into(),
                data: b"# Finding\n\nhello\n".to_vec(),
            },
            ZipEntry {
                name: "notes/empty.md".into(),
                data: Vec::new(),
            },
            ZipEntry {
                name: "utf8-\u{00e9}.md".into(),
                data: vec![0, 1, 2, 255],
            },
        ];
        let zip = store_zip(&entries, &ts);
        assert_eq!(&zip[..4], b"PK\x03\x04");
        let parsed = parse_store_zip(&zip);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "FDA-C-04.md");
        assert_eq!(parsed[0].crc, crc32(entries[0].data.as_slice()));
        assert_eq!(parsed[0].data, entries[0].data);
        assert_eq!(parsed[1].name, "notes/empty.md");
        assert_eq!(parsed[1].crc, 0);
        assert!(parsed[1].data.is_empty());
        assert_eq!(parsed[2].name, "utf8-\u{00e9}.md");
        assert_eq!(parsed[2].data, entries[2].data);
        // Entry order is preserved and offsets grow monotonically.
        assert!(parsed[0].offset < parsed[1].offset && parsed[1].offset < parsed[2].offset);

        // Deterministic: same entries + timestamp => identical bytes.
        assert_eq!(zip, store_zip(&entries, &ts));
        // DOS timestamp round-trips (21:05:07 -> 21:05:06, two-second resolution).
        let offset = parsed[0].offset as usize;
        let time = u16::from_le_bytes(zip[offset + 10..offset + 12].try_into().unwrap());
        let date = u16::from_le_bytes(zip[offset + 12..offset + 14].try_into().unwrap());
        assert_eq!(time, (21 << 11) | (5 << 5) | (7 / 2));
        assert_eq!(date, ((2026 - 1980) << 9) | (12 << 5) | 26);
    }

    #[test]
    fn empty_archive_and_large_entry_are_valid() {
        let ts = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let empty = store_zip(&[], &ts);
        assert_eq!(empty.len(), 22);
        assert_eq!(&empty[..4], b"PK\x05\x06");
        assert!(parse_store_zip(&empty).is_empty());

        // A payload larger than one 64 KiB block still stores byte-exact.
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let zip = store_zip(
            &[ZipEntry {
                name: "big.md".into(),
                data: data.clone(),
            }],
            &ts,
        );
        let parsed = parse_store_zip(&zip);
        assert_eq!(parsed[0].data, data);
    }

    #[test]
    fn crc32_matches_reference_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"hello"), 0x3610_a686);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
