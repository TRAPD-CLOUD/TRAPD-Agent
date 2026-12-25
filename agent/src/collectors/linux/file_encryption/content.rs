//! Does a file still hold what its name says?
//!
//! Encryption leaves bytes without any structure. A `.txt` full of such bytes,
//! or a `.pdf` without the PDF header, no longer holds the document it is named
//! after. That is a statement about content, not about the program that wrote
//! it, so there is no program to imitate. Compressors keep the content: their
//! output is recognised by checking the format. Formats that cannot be checked
//! are left out by their name ([`is_unchecked`]); a program that gives its
//! ciphertext such a name is not noticed.

use std::io::Read;

/// Bytes looked at per place of a file.
pub const WINDOW: usize = 4096;
/// Below this many bytes random data cannot be told from other data.
const MIN_BYTES: usize = 512;

/// What a file name promises about the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Readable text in every place.
    Text,
    /// Text at the start; may carry binary data later (scripts with a payload,
    /// mail).
    TextHead,
    /// One of the signatures in [`has_document_header`] at the start.
    Document,
    /// Output of a compressor.
    Packed,
}

const TEXT: &[&str] = &[
    "txt",
    "csv",
    "tsv",
    "md",
    "json",
    "xml",
    "html",
    "htm",
    "yaml",
    "yml",
    "ini",
    "conf",
    "cfg",
    "toml",
    "properties",
    "sql",
    "py",
    "js",
    "jsx",
    "tsx",
    "java",
    "c",
    "h",
    "cpp",
    "hpp",
    "cs",
    "go",
    "rs",
    "rb",
    "pl",
    "css",
    "scss",
    "tex",
    "rtf",
    "svg",
    "ics",
    "vcf",
    "srt",
];
const TEXT_HEAD: &[&str] = &["sh", "php", "eml", "ps", "bat", "ps1"];
const DOCUMENT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "epub", "msg", "png",
    "jpg", "jpeg", "gif", "tif", "tiff", "bmp", "webp", "psd", "heic", "mp3", "mp4", "m4a", "mov",
    "avi", "wav", "mkv", "webm", "flac", "ogg",
];
const PACKED: &[&str] = &[
    "gz", "tgz", "bz2", "xz", "zst", "lz4", "zip", "7z", "rar", "lz", "lzo",
];
/// Compressed formats without a signature that can be checked here. Their
/// content is unknown, and unknown is not destroyed: whatever carries one of
/// these names is left alone, encrypted or not.
const UNCHECKED: &[&str] = &["br", "lzma", "z", "lrz", "sz", "zlib", "deflate"];

/// Whether nothing can be said about the content of a file called `name`.
pub fn is_unchecked(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, ext)| ext);
    ext.is_some_and(|ext| UNCHECKED.iter().any(|u| ext.eq_ignore_ascii_case(u)))
}

fn kind_of_extension(ext: &str) -> Option<Kind> {
    if ext.len() > 10 {
        return None;
    }
    let ext = ext.to_ascii_lowercase();
    let ext = ext.as_str();
    if TEXT.contains(&ext) {
        Some(Kind::Text)
    } else if TEXT_HEAD.contains(&ext) {
        Some(Kind::TextHead)
    } else if DOCUMENT.contains(&ext) {
        Some(Kind::Document)
    } else if PACKED.contains(&ext) {
        Some(Kind::Packed)
    } else {
        None
    }
}

/// What `name` was before something was appended to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named<'a> {
    pub kind: Kind,
    /// The name up to the extension that says the kind: `a.pdf` of
    /// `a.pdf.id-7.locked`.
    pub original: &'a str,
}

/// The user document a file name stands for, looking past appended suffixes.
/// `None` for a packed file and for a name that promises nothing.
pub fn document_of(name: &str) -> Option<Named<'_>> {
    let mut end = name.len();
    for _ in 0..6 {
        let dot = name[..end].rfind('.').filter(|d| *d > 0)?;
        match kind_of_extension(&name[dot + 1..end]) {
            Some(Kind::Packed) | None => end = dot,
            Some(kind) => {
                return Some(Named {
                    kind,
                    original: &name[..end],
                })
            }
        }
    }
    None
}

/// Shannon entropy at the level random data of this size has.
fn is_noise(data: &[u8]) -> bool {
    let n = data.len();
    if n < MIN_BYTES {
        return false;
    }
    // Miller-Madow: a sample of n random bytes shows this much less than 8.
    let expected = 8.0 - 255.0 / (2.0 * n as f64 * std::f64::consts::LN_2);
    trapd_detection::fs_heuristics::shannon_entropy(data) >= expected - 0.25
}

fn has_document_header(head: &[u8]) -> bool {
    const AT_START: &[&[u8]] = &[
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"{\\rtf",
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF8",
        b"II*\0",
        b"MM\0*",
        b"II+\0",
        b"MM\0+",
        b"RIFF",
        b"8BPS",
        b"ID3",
        b"\x1aE\xdf\xa3",
        b"fLaC",
        b"OggS",
    ];
    let mpeg_audio = head.len() > 2 && head[0] == 0xff && head[1] & 0xe0 == 0xe0;
    // A bitmap names its own size-independent header length at offset 14.
    let bitmap = head.starts_with(b"BM") && head.get(15..18) == Some(&[0, 0, 0]);
    let quicktime = head.get(4..8).is_some_and(|t| {
        [
            b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot",
        ]
        .contains(&t.try_into().unwrap())
    });
    AT_START.iter().any(|m| head.starts_with(m))
        || mpeg_audio
        || bitmap
        || quicktime
        || head[..head.len().min(1024)]
            .windows(5)
            .any(|w| w == b"%PDF-")
}

/// Whether `head` starts the output of a compressor over readable or otherwise
/// recognisable data. gzip is unpacked, so its content decides. The other
/// formats have no decoder here; their headers are checked as far as they carry
/// a checksum or a chain. An encrypted zip entry is not packed data.
pub fn is_packed(head: &[u8]) -> bool {
    if head.starts_with(&[0x1f, 0x8b, 8]) {
        let mut plain = Vec::with_capacity(WINDOW);
        // The input is cut off, so an error at its end is expected.
        let _ = flate2::read::GzDecoder::new(head)
            .take(WINDOW as u64)
            .read_to_end(&mut plain);
        return plain.len() >= 16
            && (!is_noise(&plain) || has_document_header(&plain) || is_packed_inner(&plain));
    }
    is_packed_inner(head)
}

fn is_packed_inner(head: &[u8]) -> bool {
    let word = |at: usize| {
        head.get(at..at + 4)
            .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
    };
    if head.starts_with(b"PK\x03\x04") {
        // Bit 0 of the flags: encrypted.
        return head.get(6).is_some_and(|flags| flags & 1 == 0);
    }
    if head.starts_with(b"\xfd7zXZ\0") {
        let mut crc = flate2::Crc::new();
        crc.update(&head[6..head.len().min(8)]);
        return word(8) == Some(crc.sum());
    }
    if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return zstd_holds_content(head);
    }
    // A frame of zstd or lz4 that decoders skip; `pzstd` starts with one. What
    // follows it decides.
    if head.first().is_some_and(|b| b & 0xf0 == 0x50) && head.get(1..4) == Some(b"\x2a\x4d\x18") {
        let next = word(4).and_then(|len| head.get(8 + len as usize..));
        return next.is_some_and(is_packed_inner);
    }
    // Files of a locked git-crypt repository keep their names, and were unreadable
    // before they are replaced by unreadable ones.
    head.starts_with(b"\0GITCRYPT\0")
        || head.get(4..10) == Some(b"1AY&SY") && head.starts_with(b"BZh")
        || head.starts_with(&[0x04, 0x22, 0x4d, 0x18])
        || head.starts_with(b"7z\xbc\xaf\x27\x1c")
        || head.starts_with(b"Rar!\x1a\x07")
        || head.starts_with(b"LZIP\x01")
        || head.starts_with(b"\x89LZO\0\r\n\x1a\n")
}

/// A block stored raw can hold anything, so it is judged by what it holds.
fn zstd_holds_content(head: &[u8]) -> bool {
    let Some(&descriptor) = head.get(4) else {
        return false;
    };
    let single = descriptor & 0x20 != 0;
    let dictionary = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let size = match descriptor >> 6 {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let block = 5 + usize::from(!single) + dictionary + size;
    let Some(content) = head.get(block + 3..) else {
        return false;
    };
    match (head[block] >> 1) & 3 {
        2 => true,
        0 => !is_noise(content) || has_document_header(content),
        _ => false,
    }
}

/// The content of `file` contradicts `kind`: bytes without structure where text
/// or a known header belongs. `false` when in doubt.
pub fn contradicts(kind: Kind, sample: &Sample) -> bool {
    let head = sample.head.as_slice();
    let lost = |data: &[u8]| is_noise(data);
    match kind {
        Kind::Packed => false,
        Kind::Document => lost(head) && !has_document_header(head) && !is_packed(head),
        Kind::TextHead => lost(head) && !is_packed(head) && !has_document_header(head),
        Kind::Text => {
            if lost(head) {
                return !is_packed(head) && !has_document_header(head);
            }
            // Ransomware that skips the start of a file. A file that starts
            // with a known header is something else under a text name.
            !is_packed(head)
                && !has_document_header(head)
                && (lost(&sample.middle) || lost(&sample.end))
        }
    }
}

/// Bytes without structure and without a known format: possible ciphertext
/// under a name that promises nothing.
pub fn is_unknown_noise(sample: &Sample) -> bool {
    let head = sample.head.as_slice();
    is_noise(head) && !has_document_header(head) && !is_packed(head) && !is_other_format(head)
}

/// Compressed formats that no document name in the lists above stands for.
fn is_other_format(head: &[u8]) -> bool {
    const AT_START: &[&[u8]] = &[
        b"wOFF",
        b"wOF2",
        // JPEG XL and JPEG 2000, each in a container and bare.
        b"\0\0\0\x0cJXL \r\n\x87\n",
        b"\xff\x0a",
        b"\0\0\0\x0cjP  \r\n\x87\n",
        b"\xff\x4f\xff\x51",
        b"wvpk",
        b"MAC ",
        b"PAR1",
    ];
    AT_START.iter().any(|m| head.starts_with(m))
}

/// Up to [`WINDOW`] bytes from three places of a file.
#[derive(Debug, Default)]
pub struct Sample {
    pub head: Vec<u8>,
    pub middle: Vec<u8>,
    pub end: Vec<u8>,
}

impl Sample {
    pub fn read(file: &std::fs::File, len: u64) -> std::io::Result<Self> {
        use std::os::unix::fs::FileExt;
        let at = |offset: u64| {
            let mut data = vec![0u8; WINDOW];
            let n = file.read_at(&mut data, offset)?;
            data.truncate(n);
            std::io::Result::Ok(data)
        };
        let window = WINDOW as u64;
        let mut sample = Self {
            head: at(0)?,
            ..Self::default()
        };
        if len > window {
            sample.end = at((len - window).max(window))?;
        }
        if len > 3 * window {
            sample.middle = at(len / 2)?;
        }
        Ok(sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn random(n: usize) -> Vec<u8> {
        let mut data = vec![0u8; n];
        getrandom::fill(&mut data).unwrap();
        // Never by chance a known header.
        data[..8].copy_from_slice(b"\x9b\x01\xc7\x55\xaa\x13\xee\x42");
        data
    }

    fn text(n: usize) -> Vec<u8> {
        (0..)
            .flat_map(|i| {
                format!("{i}: the quarterly figures of the {} team\n", i * 7).into_bytes()
            })
            .take(n)
            .collect()
    }

    fn head(data: &[u8]) -> Sample {
        Sample {
            head: data[..data.len().min(WINDOW)].to_vec(),
            ..Sample::default()
        }
    }

    #[test]
    fn a_name_is_read_past_what_was_appended() {
        for (name, original) in [
            ("a.pdf", Some("a.pdf")),
            ("a.PDF", Some("a.PDF")),
            ("a.pdf.locked", Some("a.pdf")),
            ("a.docx.[x@y.z].id-7.crypt", Some("a.docx")),
            ("a.docx.1.2.3.4.5.6", None), // more suffixes than are looked at
            ("a.docx.id-7.crypt", Some("a.docx")),
            ("a.txt.gz", Some("a.txt")),
            ("a.gz", None),
            ("a.bin", None),
            (".pdf", None),
            ("pdf", None),
            ("", None),
        ] {
            let found = document_of(name).map(|n| n.original);
            assert_eq!(found, original, "{name}");
        }
    }

    #[test]
    fn a_format_that_cannot_be_checked_is_unknown() {
        for name in ["app.js.br", "a.csv.lzma", "a.txt.Z", "a.LRZ", "a.txt.sz"] {
            assert!(is_unchecked(name), "{name}");
        }
        for name in ["a.txt", "br", "a.br.locked", "a.txt.gz", "a.txt.enc"] {
            assert!(!is_unchecked(name), "{name}");
        }
    }

    #[test]
    fn random_bytes_contradict_text_and_documents() {
        for n in [512, 1000, 4096] {
            for _ in 0..50 {
                let mut data = random(n);
                // Chance alone may produce the two bytes of an MP3 frame.
                data[0] = 1;
                let s = head(&data);
                assert!(contradicts(Kind::Text, &s), "{n}");
                assert!(contradicts(Kind::Document, &s), "{n}");
                assert!(is_unknown_noise(&s), "{n}");
            }
        }
        assert!(!contradicts(Kind::Text, &head(&random(511))), "too short");
    }

    #[test]
    fn real_content_does_not() {
        assert!(!contradicts(Kind::Text, &head(&text(4096))));
        let utf16: Vec<u8> = String::from_utf8(text(2048))
            .unwrap()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(!contradicts(Kind::Text, &head(&utf16)));
        let chinese: String = (0..1300)
            .map(|i| char::from_u32(0x4e00 + (i * 7919) % 5000).unwrap())
            .collect();
        assert!(!contradicts(Kind::Text, &head(chinese.as_bytes())));
        for magic in [&b"%PDF-1.7\n"[..], b"PK\x03\x04", b"\xff\xd8\xff\xe0"] {
            let mut data = random(4096);
            data[..magic.len()].copy_from_slice(magic);
            assert!(!contradicts(Kind::Document, &head(&data)));
        }
    }

    #[test]
    fn a_skipped_start_is_noticed_in_text_only() {
        let mut s = head(&text(4096));
        s.middle = random(4096);
        assert!(contradicts(Kind::Text, &s));
        assert!(!contradicts(Kind::TextHead, &s), "a script with a payload");
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut out = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        out.write_all(data).unwrap();
        out.finish().unwrap()
    }

    #[test]
    fn gzip_is_judged_by_what_is_inside() {
        assert!(is_packed(&gzip(&text(200_000))[..WINDOW]));
        let mut pdf = random(20_000);
        pdf[..8].copy_from_slice(b"%PDF-1.7");
        assert!(is_packed(&gzip(&pdf)[..WINDOW]));
        assert!(
            !is_packed(&gzip(&random(20_000))[..WINDOW]),
            "wrapped noise"
        );
        let mut fake = random(4096);
        fake[..3].copy_from_slice(&[0x1f, 0x8b, 8]);
        assert!(!is_packed(&fake), "only the magic");
    }

    #[test]
    fn git_crypt_says_so_itself() {
        let mut data = random(4096);
        data[..10].copy_from_slice(b"\0GITCRYPT\0");
        assert!(!contradicts(Kind::Text, &head(&data)));
        assert!(!contradicts(Kind::Document, &head(&data)));
    }

    #[test]
    fn a_magic_alone_does_not_make_xz_zstd_or_zip() {
        for magic in [
            &b"\xfd7zXZ\0\0\x04"[..],
            &[0x28, 0xb5, 0x2f, 0xfd, 0x24, 0, 1, 0], // raw block
            b"PK\x03\x04\x14\0\x01\0",                // encrypted entry
        ] {
            let mut data = random(4096);
            data[..magic.len()].copy_from_slice(magic);
            assert!(!is_packed(&data), "{magic:x?}");
        }
    }

    #[test]
    fn formats_without_a_document_name_are_known() {
        for magic in [
            &b"wOFF"[..],
            b"wOF2",
            b"\xff\x0a",
            b"\0\0\0\x0cJXL \r\n\x87\n",
            b"\0\0\0\x0cjP  \r\n\x87\n",
            b"\xff\x4f\xff\x51",
            b"wvpk",
            b"MAC ",
            b"PAR1",
        ] {
            let mut data = random(4096);
            data[..magic.len()].copy_from_slice(magic);
            assert!(!is_unknown_noise(&head(&data)), "{magic:x?}");
            // Under the name of a document they are no excuse.
            assert!(contradicts(Kind::Text, &head(&data)), "{magic:x?}");
        }
    }

    #[test]
    fn a_skippable_frame_is_judged_by_what_follows() {
        let skip = b"\x50\x2a\x4d\x18\x04\0\0\0\x99\x99\0\0";
        let compressed = b"\x28\xb5\x2f\xfd\x24\0\x05\0"; // block type 2
        let mut data = random(4096);
        data[..12].copy_from_slice(skip);
        assert!(!is_packed(&data), "noise follows");
        data[12..20].copy_from_slice(compressed);
        assert!(is_packed(&data));
        data[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!is_packed(&data), "leads out of what was read");
    }

    #[test]
    fn a_sample_covers_start_middle_and_end() {
        let path = std::env::temp_dir().join(format!("trapd-sample-{}", uuid::Uuid::new_v4()));
        let mut data = vec![b'a'; WINDOW];
        data.extend(vec![b'b'; 4 * WINDOW]);
        data.extend(vec![b'c'; WINDOW]);
        std::fs::write(&path, &data).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let s = Sample::read(&file, data.len() as u64).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(s.head.iter().all(|b| *b == b'a'));
        assert!(s.middle.iter().all(|b| *b == b'b'));
        assert!(s.end.iter().all(|b| *b == b'c') && s.end.len() == WINDOW);
    }
}
