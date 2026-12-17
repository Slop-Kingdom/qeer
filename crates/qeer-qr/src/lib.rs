pub mod paper;
pub mod render;
pub mod scan;

use qeer_core::frame::{self, Frame};
use qrcode::{Color, EcLevel, QrCode, Version};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ecc {
    L,
    M,
    Q,
    H,
}

impl Ecc {
    fn level(self) -> EcLevel {
        match self {
            Ecc::L => EcLevel::L,
            Ecc::M => EcLevel::M,
            Ecc::Q => EcLevel::Q,
            Ecc::H => EcLevel::H,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Ecc::L => "L",
            Ecc::M => "M",
            Ecc::Q => "Q",
            Ecc::H => "H",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Text,
    Bytes,
}

pub const MIN_VERSION: u8 = 1;
pub const MAX_VERSION: u8 = 40;

pub fn content(frame: &Frame, mode: Mode) -> Vec<u8> {
    match mode {
        Mode::Text => frame.to_text().into_bytes(),
        Mode::Bytes => frame.to_qr_bytes(),
    }
}

fn worst_case(frame_len: usize, mode: Mode) -> Vec<u8> {
    match mode {
        Mode::Text => {
            let mut s = frame::TEXT_PREFIX.as_bytes().to_vec();
            s.resize(frame::text_len(frame_len), b'A');
            s
        }
        Mode::Bytes => {
            let mut s = frame::BYTES_PREFIX.to_vec();
            s.resize(frame::bytes_len(frame_len), 0);
            s
        }
    }
}

fn fits(frame_len: usize, ecc: Ecc, version: u8, mode: Mode) -> bool {
    QrCode::with_version(
        worst_case(frame_len, mode),
        Version::Normal(i16::from(version)),
        ecc.level(),
    )
    .is_ok()
}

pub fn frame_capacity(ecc: Ecc, max_version: u8, mode: Mode) -> usize {
    let version = max_version.clamp(MIN_VERSION, MAX_VERSION);
    let (mut lo, mut hi) = (0usize, 4096usize);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if fits(mid, ecc, version, mode) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

#[derive(Clone, Debug)]
pub struct Code {
    pub width: usize,
    pub version: u8,
    pub ecc: Ecc,
    pub content: Vec<u8>,
    dark: Vec<bool>,
}

impl Code {
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        self.dark[y * self.width + x]
    }

    pub fn runs(&self, y: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut x = 0;
        while x < self.width {
            if self.is_dark(x, y) {
                let start = x;
                while x < self.width && self.is_dark(x, y) {
                    x += 1;
                }
                out.push((start, x - start));
            } else {
                x += 1;
            }
        }
        out
    }
}

fn version_number(code: &QrCode) -> u8 {
    match code.version() {
        Version::Normal(v) | Version::Micro(v) => v as u8,
    }
}

fn from_qr(code: QrCode, ecc: Ecc, content: Vec<u8>) -> Code {
    let width = code.width();
    let mut dark = Vec::with_capacity(width * width);
    for y in 0..width {
        for x in 0..width {
            dark.push(code[(x, y)] == Color::Dark);
        }
    }
    Code {
        width,
        version: version_number(&code),
        ecc,
        content,
        dark,
    }
}

pub fn encode(content: Vec<u8>, ecc: Ecc, version: Option<u8>) -> Result<Code, String> {
    let code = match version {
        Some(v) => QrCode::with_version(&content, Version::Normal(i16::from(v)), ecc.level()),
        None => QrCode::with_error_correction_level(&content, ecc.level()),
    }
    .map_err(|e| format!("QR encoding failed: {e}"))?;
    Ok(from_qr(code, ecc, content))
}

pub fn build(frames: &[Frame], mode: Mode, ecc: Ecc, max_version: u8) -> Result<Vec<Code>, String> {
    let contents: Vec<Vec<u8>> = frames.iter().map(|f| content(f, mode)).collect();
    let mut version = MIN_VERSION;
    for c in &contents {
        let code = encode(c.clone(), ecc, None)?;
        version = version.max(code.version);
    }
    if version > max_version {
        return Err(format!(
            "needs QR version {version}, above the maximum of {max_version}"
        ));
    }
    contents
        .into_iter()
        .map(|c| encode(c, ecc, Some(version)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_capacities() {
        let text = frame_capacity(Ecc::L, 40, Mode::Text);
        assert!(frame::text_len(text) <= 4296 && frame::text_len(text + 1) > 4296);
        let bytes = frame_capacity(Ecc::M, 40, Mode::Bytes);
        assert_eq!(frame::bytes_len(bytes), 2331);
        assert!(frame_capacity(Ecc::H, 1, Mode::Text) < 10);
    }
}
