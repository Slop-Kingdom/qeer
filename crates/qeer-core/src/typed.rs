use crate::base32;
use crate::error::{Error, Result, hex};
use crate::frame::Frame;

pub const HEADER: &str = "QEER PART";
pub const CHARS_PER_LINE: usize = 40;
pub const GROUP: usize = 5;
const CTX_LINE: &str = "qeer 2026-12-17 typed line check";

pub fn line_check(number: u16, data: &str) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(CTX_LINE);
    hasher.update(&number.to_be_bytes());
    hasher.update(data.as_bytes());
    let hash = hasher.finalize();
    let b = hash.as_bytes();
    let v = (u16::from(b[0]) << 2) | (u16::from(b[1]) >> 6);
    let mut out = String::with_capacity(2);
    out.push(char::from(base32::ALPHABET[usize::from(v >> 5)]));
    out.push(char::from(base32::ALPHABET[usize::from(v & 31)]));
    out
}

pub fn header_line(frame: &Frame) -> String {
    format!(
        "{HEADER} {}/{} {}",
        frame.index,
        frame.count,
        hex(&frame.msg_id)
    )
}

pub fn data_lines(frame: &Frame) -> Vec<String> {
    let data = base32::encode(&frame.to_bytes());
    let count = data.len().div_ceil(CHARS_PER_LINE);
    let width = count.to_string().len().max(2);
    data.as_bytes()
        .chunks(CHARS_PER_LINE)
        .enumerate()
        .map(|(i, line)| {
            let number = (i + 1) as u16;
            let text = std::str::from_utf8(line).expect("ASCII");
            let groups: Vec<&str> = line
                .chunks(GROUP)
                .map(|g| std::str::from_utf8(g).expect("ASCII"))
                .collect();
            format!(
                "{:0width$} {}  {}",
                number,
                groups.join(" "),
                line_check(number, text)
            )
        })
        .collect()
}

pub fn render(frame: &Frame) -> Vec<String> {
    let mut lines = vec![header_line(frame)];
    lines.extend(data_lines(frame));
    lines
}

struct Block {
    label: String,
    lines: Vec<Vec<String>>,
}

fn is_header(tokens: &[&str]) -> bool {
    tokens.len() >= 2
        && tokens[0].eq_ignore_ascii_case("QEER")
        && tokens[1].eq_ignore_ascii_case("PART")
}

fn canonical(token: &str) -> Option<String> {
    let mut out = String::with_capacity(token.len());
    for c in token.chars() {
        if c == '-' {
            continue;
        }
        out.push(base32::canonical(c)?);
    }
    Some(out)
}

fn decode_block(block: &Block) -> Result<Frame> {
    let mut data = String::new();
    let mut bad = Vec::new();
    for (expected, tokens) in (1u32..).zip(block.lines.iter()) {
        let number: u32 = tokens[0]
            .parse()
            .map_err(|_| Error::Encoding(format!("{}: bad line number", block.label)))?;
        if number != expected {
            return Err(Error::Damaged(format!(
                "{}: expected line {:02} but found line {:02}",
                block.label, expected, number
            )));
        }
        let body = tokens[1..tokens.len() - 1].concat();
        let canon = canonical(&body).ok_or_else(|| {
            Error::Damaged(format!(
                "{}: line {:02} has a character that is not Base32",
                block.label, number
            ))
        })?;
        let check = canonical(&tokens[tokens.len() - 1]).unwrap_or_default();
        if number > u32::from(u16::MAX) || check != line_check(number as u16, &canon) {
            bad.push(format!("{number:02}"));
        }
        data.push_str(&canon);
    }
    if !bad.is_empty() {
        return Err(Error::Damaged(format!(
            "{}: line(s) {} fail their check, probably a typo",
            block.label,
            bad.join(", ")
        )));
    }
    let bytes =
        base32::decode(&data).map_err(|e| Error::Damaged(format!("{}: {e}", block.label)))?;
    Frame::from_bytes(&bytes).map_err(|e| match e {
        Error::Damaged(m) => Error::Damaged(format!("{}: {m}", block.label)),
        other => other,
    })
}

pub fn parse(input: &str) -> Vec<Result<Frame>> {
    let mut blocks: Vec<Block> = Vec::new();
    for line in input.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        if is_header(&tokens) {
            let label = match tokens.get(2) {
                Some(n) => format!("typed part {n}"),
                None => "typed part".to_string(),
            };
            blocks.push(Block {
                label,
                lines: Vec::new(),
            });
        } else if tokens.len() >= 3
            && tokens[0].chars().all(|c| c.is_ascii_digit())
            && let Some(block) = blocks.last_mut()
        {
            block
                .lines
                .push(tokens.iter().map(|t| t.to_string()).collect());
        }
    }
    blocks
        .iter()
        .filter(|b| !b.lines.is_empty())
        .map(decode_block)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::split;

    #[test]
    fn round_trip_and_typos() {
        let message: Vec<u8> = (0..700u32).map(|i| (i * 13 + 5) as u8).collect();
        let frames = split(&message, 2);
        let text: String = frames.iter().flat_map(render).map(|l| l + "\n").collect();
        let parsed: Vec<Frame> = parse(&text).into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(parsed, frames);
        let lower: String = text
            .lines()
            .map(|l| {
                let mut tokens: Vec<String> = l.split(' ').map(String::from).collect();
                if tokens[0].chars().all(|c| c.is_ascii_digit()) {
                    for t in tokens.iter_mut().skip(1) {
                        *t = t.to_lowercase().replace('0', "o").replace('1', "l");
                    }
                }
                tokens.join(" ") + "\n"
            })
            .collect();
        let parsed: Vec<Frame> = parse(&lower).into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(parsed, frames);
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        let target = &mut lines[3];
        let pos = target.find(' ').unwrap() + 2;
        let old = target.as_bytes()[pos];
        let new = if old == b'A' { 'B' } else { 'A' };
        target.replace_range(pos..pos + 1, &new.to_string());
        let results = parse(&lines.join("\n"));
        match &results[0] {
            Err(Error::Damaged(m)) => assert!(m.contains("03"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert!(results[1].is_ok());
    }
}
