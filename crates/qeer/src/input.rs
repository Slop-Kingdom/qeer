use std::io::{self, IsTerminal, Read};
use std::path::Path;

use qeer_core::payload::{Meta, clean_name};
use qeer_core::{Frame, scan_text};
use qeer_qr::scan;
use zeroize::Zeroizing;

use crate::fail::{Failure, Outcome, io};

pub const SNIFF: usize = 64 * 1024;

pub struct Loaded {
    pub data: Zeroizing<Vec<u8>>,
    pub meta: Meta,
}

pub fn read_stream<R: Read>(mut reader: R, cap: usize, name: Option<String>) -> io::Result<Loaded> {
    let mut data = Zeroizing::new(Vec::new());
    let mut hasher = blake3::Hasher::new();
    let mut total = 0u64;
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        total += n as u64;
        let room = cap.saturating_sub(data.len());
        data.extend_from_slice(&buf[..n.min(room)]);
    }
    Ok(Loaded {
        data,
        meta: Meta {
            total_size: total,
            content_hash: *hasher.finalize().as_bytes(),
            name,
        },
    })
}

pub fn from_bytes(bytes: &[u8], name: Option<String>) -> Loaded {
    Loaded {
        data: Zeroizing::new(bytes.to_vec()),
        meta: Meta {
            total_size: bytes.len() as u64,
            content_hash: *blake3::hash(bytes).as_bytes(),
            name,
        },
    }
}

pub fn file_name(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(clean_name)
}

pub fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

pub fn read_all(path: &Path) -> Outcome<Vec<u8>> {
    if path.as_os_str() == "-" {
        let mut out = Vec::new();
        io::stdin()
            .read_to_end(&mut out)
            .map_err(io("cannot read standard input"))?;
        Ok(out)
    } else {
        std::fs::read(path).map_err(io(format!("cannot read {}", path.display())))
    }
}

#[derive(Default)]
pub struct Collected {
    pub frames: Vec<Frame>,
    pub problems: Vec<String>,
    pub foreign: usize,
}

impl Collected {
    pub fn add_bytes(&mut self, label: &str, bytes: &[u8]) -> Outcome<()> {
        if scan::is_image(bytes) {
            let contents =
                scan::decode_image(bytes).map_err(|e| Failure::new(format!("{label}: {e}")))?;
            if contents.is_empty() {
                self.problems
                    .push(format!("{label}: no QR code found in the image"));
            }
            for content in contents {
                match qeer_core::frame::from_qr_content(&content) {
                    Ok(f) => self.frames.push(f),
                    Err(qeer_core::Error::Encoding(_)) => self.foreign += 1,
                    Err(e) => self.problems.push(format!("{label}: {e}")),
                }
            }
        } else {
            let text = String::from_utf8_lossy(bytes);
            let results = scan_text(&text);
            if results.is_empty() {
                self.problems.push(format!("{label}: no qeer text found"));
            }
            for r in results {
                match r {
                    Ok(f) => self.frames.push(f),
                    Err(e) => self.problems.push(format!("{label}: {e}")),
                }
            }
        }
        Ok(())
    }
}

pub fn looks_like_qeer(bytes: &[u8]) -> bool {
    if scan::is_image(bytes) {
        return scan::decode_image(bytes)
            .map(|cs| {
                cs.iter()
                    .any(|c| qeer_core::frame::from_qr_content(c).is_ok())
            })
            .unwrap_or(false);
    }
    let head = &bytes[..bytes.len().min(SNIFF)];
    let text = String::from_utf8_lossy(head);
    scan_text(&text).iter().any(|r| r.is_ok())
}
