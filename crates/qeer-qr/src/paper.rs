use std::io::Write;

use flate2::{Compression, write::ZlibEncoder};
use unicode_normalization::UnicodeNormalization;

use crate::Code;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    A4,
    Letter,
}

impl PageSize {
    fn dims(self) -> (f32, f32) {
        match self {
            PageSize::A4 => (595.28, 841.89),
            PageSize::Letter => (612.0, 792.0),
        }
    }
}

pub struct Part<'a> {
    pub code: &'a Code,
    pub caption: String,
    pub typed: Vec<String>,
}

pub struct Sheet<'a> {
    pub title: String,
    pub intro: Vec<String>,
    pub footer: String,
    pub page: PageSize,
    pub parts: Vec<Part<'a>>,
}

const MARGIN: f32 = 42.0;
const FOOTER_SPACE: f32 = 26.0;
const QUIET: usize = 4;
const MAX_QR: f32 = 340.0;
const MAX_MODULE: f32 = 8.0;
const TYPED_SIZE: f32 = 9.0;
const TYPED_LEAD: f32 = 11.5;

fn win_ansi(c: char) -> Option<u8> {
    let special = [
        ('€', 0x80),
        ('‚', 0x82),
        ('ƒ', 0x83),
        ('„', 0x84),
        ('…', 0x85),
        ('†', 0x86),
        ('‡', 0x87),
        ('ˆ', 0x88),
        ('‰', 0x89),
        ('Š', 0x8A),
        ('‹', 0x8B),
        ('Œ', 0x8C),
        ('Ž', 0x8E),
        ('‘', 0x91),
        ('’', 0x92),
        ('“', 0x93),
        ('”', 0x94),
        ('•', 0x95),
        ('–', 0x96),
        ('—', 0x97),
        ('˜', 0x98),
        ('™', 0x99),
        ('š', 0x9A),
        ('›', 0x9B),
        ('œ', 0x9C),
        ('ž', 0x9E),
        ('Ÿ', 0x9F),
    ];
    match c {
        ' '..='~' => Some(c as u8),
        '\u{a0}'..='\u{ff}' => Some(c as u32 as u8),
        _ => special.iter().find(|(s, _)| *s == c).map(|(_, b)| *b),
    }
}

fn latin(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '(' | ')' | '\\') {
            out.push(b'\\');
            out.push(c as u8);
        } else if let Some(b) = win_ansi(c) {
            out.push(b);
        } else if c == '→' {
            out.extend_from_slice(b"->");
        } else {
            let base: Vec<u8> = c
                .to_string()
                .nfd()
                .filter(|d| !('\u{300}'..='\u{36f}').contains(d))
                .filter_map(win_ansi)
                .collect();
            let fallback = match c {
                'đ' => b"dj".as_slice(),
                'Đ' => b"Dj".as_slice(),
                'ł' => b"l".as_slice(),
                'Ł' => b"L".as_slice(),
                'ß' => b"ss".as_slice(),
                _ => b"?".as_slice(),
            };
            if base.is_empty() {
                out.extend_from_slice(fallback);
            } else {
                out.extend(base);
            }
        }
    }
    out
}

struct Layout {
    w: f32,
    h: f32,
    y: f32,
    pages: Vec<Vec<u8>>,
}

impl Layout {
    fn new(size: PageSize) -> Self {
        let (w, h) = size.dims();
        Layout {
            w,
            h,
            y: h - MARGIN,
            pages: vec![Vec::new()],
        }
    }

    fn ops(&mut self) -> &mut Vec<u8> {
        self.pages.last_mut().expect("at least one page")
    }

    fn new_page(&mut self) {
        self.pages.push(Vec::new());
        self.y = self.h - MARGIN;
    }

    fn room(&self) -> f32 {
        self.y - MARGIN - FOOTER_SPACE
    }

    fn text_at(&mut self, font: &str, size: f32, x: f32, y: f32, s: &str) {
        let mut op = format!("BT /{font} {size:.1} Tf {x:.2} {y:.2} Td (").into_bytes();
        op.extend(latin(s));
        op.extend_from_slice(b") Tj ET\n");
        self.ops().extend(op);
    }

    fn line(&mut self, font: &str, size: f32, lead: f32, s: &str) {
        self.y -= lead;
        let y = self.y;
        self.text_at(font, size, MARGIN, y, s);
    }

    fn rule(&mut self) {
        self.y -= 8.0;
        let (x1, y) = (self.w - MARGIN, self.y);
        let op = format!("0.6 G 0.5 w {MARGIN:.2} {y:.2} m {x1:.2} {y:.2} l S 0 G\n");
        self.ops().extend(op.into_bytes());
        self.y -= 6.0;
    }

    fn qr(&mut self, code: &Code) {
        let modules = code.width + 2 * QUIET;
        let content_w = self.w - 2.0 * MARGIN;
        let size = (modules as f32 * MAX_MODULE).min(MAX_QR).min(content_w);
        let u = size / modules as f32;
        let x0 = (self.w - size) / 2.0 + QUIET as f32 * u;
        let top = self.y - QUIET as f32 * u;
        let mut op = String::from("0 g\n");
        for y in 0..code.width {
            for (x, len) in code.runs(y) {
                op.push_str(&format!(
                    "{:.3} {:.3} {:.3} {:.3} re\n",
                    x0 + x as f32 * u,
                    top - (y + 1) as f32 * u,
                    len as f32 * u,
                    u
                ));
            }
        }
        op.push_str("f\n");
        self.ops().extend(op.into_bytes());
        self.y -= size;
    }

    fn qr_height(&self, code: &Code) -> f32 {
        let modules = code.width + 2 * QUIET;
        (modules as f32 * MAX_MODULE)
            .min(MAX_QR)
            .min(self.w - 2.0 * MARGIN)
    }
}

pub fn pdf(sheet: &Sheet) -> Vec<u8> {
    let mut l = Layout::new(sheet.page);
    l.line("F1", 18.0, 18.0, &sheet.title);
    l.y -= 4.0;
    for line in &sheet.intro {
        l.line("F2", 9.0, 12.0, line);
    }
    l.rule();
    for part in &sheet.parts {
        let need = 20.0 + l.qr_height(part.code) + 2.0 * TYPED_LEAD;
        if l.room() < need {
            l.new_page();
        }
        l.line("F1", 11.0, 14.0, &part.caption);
        l.qr(part.code);
        l.y -= 4.0;
        for line in &part.typed {
            if l.room() < TYPED_LEAD {
                l.new_page();
                let cont = format!("{} (continued)", part.caption);
                l.line("F1", 11.0, 14.0, &cont);
                l.y -= 4.0;
            }
            l.line("F3", TYPED_SIZE, TYPED_LEAD, line);
        }
        l.y -= 14.0;
    }
    let total = l.pages.len();
    for i in 0..total {
        let text = format!("{} · page {} of {}", sheet.footer, i + 1, total);
        let mut op = format!("BT /F2 8.0 Tf {MARGIN:.2} {:.2} Td (", MARGIN - 14.0).into_bytes();
        op.extend(latin(&text));
        op.extend_from_slice(b") Tj ET\n");
        l.pages[i].extend(op);
    }
    write_pdf(&l.pages, l.w, l.h, &sheet.title)
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).expect("memory write");
    enc.finish().expect("memory write")
}

fn write_pdf(pages: &[Vec<u8>], w: f32, h: f32, title: &str) -> Vec<u8> {
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let n = pages.len();
    let first_page = 7;
    let kids: Vec<String> = (0..n)
        .map(|i| format!("{} 0 R", first_page + 2 * i))
        .collect();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(format!("<< /Type /Pages /Kids [{}] /Count {n} >>", kids.join(" ")).into_bytes());
    for font in ["Helvetica-Bold", "Helvetica", "Courier"] {
        objects.push(
            format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{font} /Encoding /WinAnsiEncoding >>"
            )
            .into_bytes(),
        );
    }
    let mut info = b"<< /Producer (qeer) /Title (".to_vec();
    info.extend(latin(title));
    info.extend_from_slice(b") >>");
    objects.push(info);
    for (i, ops) in pages.iter().enumerate() {
        let content_id = first_page + 2 * i + 1;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w:.2} {h:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );
        let packed = deflate(ops);
        let mut stream = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n",
            packed.len()
        )
        .into_bytes();
        stream.extend(packed);
        stream.extend_from_slice(b"\nendstream");
        objects.push(stream);
    }
    let mut out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", i + 1).into_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).into_bytes());
    for off in offsets {
        out.extend(format!("{off:010} 00000 n \n").into_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .into_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::latin;

    #[test]
    fn transliterates() {
        assert_eq!(
            latin("ključ · šž (x)"),
            b"kljuc \xb7 \x9a\x9e \\(x\\)".to_vec()
        );
        assert_eq!(latin("Đurđa"), b"Djurdja".to_vec());
    }
}
