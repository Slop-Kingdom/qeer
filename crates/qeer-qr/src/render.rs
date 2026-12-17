use std::fmt::Write as _;

use image::{ExtendedColorType, ImageEncoder, codecs::png::PngEncoder};

use crate::Code;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub [u8; 3]);

impl Rgb {
    pub const BLACK: Rgb = Rgb([0, 0, 0]);
    pub const WHITE: Rgb = Rgb([255, 255, 255]);

    pub fn parse(s: &str) -> Result<Rgb, String> {
        let named = match s.to_ascii_lowercase().as_str() {
            "black" => Some(Rgb::BLACK),
            "white" => Some(Rgb::WHITE),
            "navy" => Some(Rgb([0, 0, 128])),
            "darkgreen" => Some(Rgb([0, 100, 0])),
            "maroon" => Some(Rgb([128, 0, 0])),
            "purple" => Some(Rgb([128, 0, 128])),
            _ => None,
        };
        if let Some(c) = named {
            return Ok(c);
        }
        let hex = s.trim_start_matches('#');
        let expanded: String = match hex.len() {
            3 => hex.chars().flat_map(|c| [c, c]).collect(),
            6 => hex.to_string(),
            _ => return Err(format!("colour {s:?} is not #RGB, #RRGGBB or a known name")),
        };
        let v =
            u32::from_str_radix(&expanded, 16).map_err(|_| format!("colour {s:?} is not hex"))?;
        Ok(Rgb([(v >> 16) as u8, (v >> 8) as u8, v as u8]))
    }

    pub fn hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.0[0], self.0[1], self.0[2])
    }

    fn luma(self) -> f32 {
        0.2126 * f32::from(self.0[0])
            + 0.7152 * f32::from(self.0[1])
            + 0.0722 * f32::from(self.0[2])
    }

    fn is_gray(self) -> bool {
        self.0[0] == self.0[1] && self.0[1] == self.0[2]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Style {
    pub scale: u32,
    pub margin: u32,
    pub fg: Rgb,
    pub bg: Rgb,
}

impl Style {
    pub fn contrast_warning(&self) -> Option<String> {
        let (fg, bg) = (self.fg.luma(), self.bg.luma());
        if fg >= bg {
            Some("the foreground is lighter than the background; many scanners cannot read inverted codes".into())
        } else if bg - fg < 100.0 {
            Some(
                "low contrast between foreground and background may make the code hard to scan"
                    .into(),
            )
        } else {
            None
        }
    }
}

pub fn grid_columns(n: usize) -> usize {
    let mut c = 1;
    while c * c < n {
        c += 1;
    }
    c
}

fn cell(code: &Code, style: &Style) -> u32 {
    (code.width as u32 + 2 * style.margin) * style.scale
}

pub fn raster(codes: &[&Code], style: &Style) -> (u32, u32, Vec<[u8; 3]>) {
    let cols = grid_columns(codes.len()) as u32;
    let rows = (codes.len() as u32).div_ceil(cols);
    let size = codes.iter().map(|c| cell(c, style)).max().unwrap_or(0);
    let (w, h) = (cols * size, rows * size);
    let mut pixels = vec![style.bg.0; (w * h) as usize];
    for (i, code) in codes.iter().enumerate() {
        let ox = (i as u32 % cols) * size + style.margin * style.scale;
        let oy = (i as u32 / cols) * size + style.margin * style.scale;
        for y in 0..code.width {
            for x in 0..code.width {
                if code.is_dark(x, y) {
                    for dy in 0..style.scale {
                        let row = (oy + y as u32 * style.scale + dy) * w;
                        let start = (row + ox + x as u32 * style.scale) as usize;
                        pixels[start..start + style.scale as usize].fill(style.fg.0);
                    }
                }
            }
        }
    }
    (w, h, pixels)
}

pub fn png(codes: &[&Code], style: &Style) -> Vec<u8> {
    let (w, h, pixels) = raster(codes, style);
    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    if style.fg.is_gray() && style.bg.is_gray() {
        let gray: Vec<u8> = pixels.iter().map(|p| p[0]).collect();
        encoder
            .write_image(&gray, w, h, ExtendedColorType::L8)
            .expect("PNG encoding to memory cannot fail");
    } else {
        let rgb: Vec<u8> = pixels.iter().flatten().copied().collect();
        encoder
            .write_image(&rgb, w, h, ExtendedColorType::Rgb8)
            .expect("PNG encoding to memory cannot fail");
    }
    out
}

pub fn luma(codes: &[&Code], style: &Style) -> (usize, usize, Vec<u8>) {
    let gray = Style {
        fg: Rgb::BLACK,
        bg: Rgb::WHITE,
        ..*style
    };
    let (w, h, pixels) = raster(codes, &gray);
    (
        w as usize,
        h as usize,
        pixels.iter().map(|p| p[0]).collect(),
    )
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn svg(codes: &[&Code], style: &Style, captions: &[String]) -> String {
    let cols = grid_columns(codes.len());
    let rows = codes.len().div_ceil(cols);
    let size = codes
        .iter()
        .map(|c| c.width as u32 + 2 * style.margin)
        .max()
        .unwrap_or(0) as usize;
    let caption_h = if captions.is_empty() { 0 } else { 3 };
    let (w, h) = (cols * size, rows * (size + caption_h));
    let scale = style.scale.max(1) as usize;
    let mut s = String::new();
    let _ = write!(
        s,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {w} {h}\" shape-rendering=\"crispEdges\">",
        w * scale,
        h * scale
    );
    let _ = write!(
        s,
        "<rect width=\"{w}\" height=\"{h}\" fill=\"{}\"/><path fill=\"{}\" d=\"",
        style.bg.hex(),
        style.fg.hex()
    );
    for (i, code) in codes.iter().enumerate() {
        let ox = (i % cols) * size + style.margin as usize;
        let oy = (i / cols) * (size + caption_h) + style.margin as usize;
        for y in 0..code.width {
            for (x, len) in code.runs(y) {
                let _ = write!(s, "M{} {}h{len}v1h-{len}z", ox + x, oy + y);
            }
        }
    }
    s.push_str("\"/>");
    for (i, caption) in captions.iter().enumerate().take(codes.len()) {
        let cx = (i % cols) * size + size / 2;
        let cy = (i / cols) * (size + caption_h) + size + 2;
        let _ = write!(
            s,
            "<text x=\"{cx}\" y=\"{cy}\" font-family=\"monospace\" font-size=\"2\" text-anchor=\"middle\" fill=\"{}\">{}</text>",
            style.fg.hex(),
            escape_xml(caption)
        );
    }
    s.push_str("</svg>\n");
    s
}

pub fn terminal_dims(code: &Code, margin: u32) -> (usize, usize) {
    let total = code.width + 2 * margin as usize;
    (total, total.div_ceil(2))
}

pub fn terminal(code: &Code, margin: u32, color: bool, light_background: bool) -> String {
    let m = margin as usize;
    let total = code.width + 2 * m;
    let dark = |x: usize, y: usize| -> bool {
        x >= m && y >= m && x < m + code.width && y < m + code.width && code.is_dark(x - m, y - m)
    };
    let ink = |x: usize, y: usize| -> bool {
        if y >= total {
            return !color && !light_background;
        }
        if color || light_background {
            dark(x, y)
        } else {
            !dark(x, y)
        }
    };
    let mut s = String::new();
    for row in (0..total).step_by(2) {
        if color {
            s.push_str("\x1b[38;5;16m\x1b[48;5;231m");
        }
        for x in 0..total {
            s.push(match (ink(x, row), ink(x, row + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        if color {
            s.push_str("\x1b[0m");
        }
        s.push('\n');
    }
    s
}
