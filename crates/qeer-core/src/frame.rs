use std::collections::BTreeMap;

use crate::base45;
use crate::error::{Error, Result, hex};

pub const FRAME_VERSION: u8 = 1;
pub const HEAD_LEN: usize = 7;
pub const CHECK_LEN: usize = 8;
pub const OVERHEAD: usize = HEAD_LEN + CHECK_LEN;
pub const MAX_PARTS: usize = 255;
pub const TEXT_PREFIX: &str = "QEER:";
pub const BYTES_PREFIX: &[u8; 4] = b"QEER";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub count: u8,
    pub index: u8,
    pub msg_id: [u8; 4],
    pub chunk: Vec<u8>,
}

pub fn message_id(message: &[u8]) -> [u8; 4] {
    blake3::hash(message).as_bytes()[..4]
        .try_into()
        .expect("4 bytes")
}

fn check(bytes: &[u8]) -> [u8; CHECK_LEN] {
    blake3::hash(bytes).as_bytes()[..CHECK_LEN]
        .try_into()
        .expect("8 bytes")
}

impl Frame {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OVERHEAD + self.chunk.len());
        out.push(FRAME_VERSION);
        out.push(self.count);
        out.push(self.index);
        out.extend_from_slice(&self.msg_id);
        out.extend_from_slice(&self.chunk);
        let c = check(&out);
        out.extend_from_slice(&c);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Frame> {
        if bytes.len() < OVERHEAD + 1 {
            return Err(Error::Encoding("frame is too short".into()));
        }
        if bytes[0] != FRAME_VERSION {
            return Err(Error::Unsupported(format!(
                "frame version {}; a newer qeer is needed",
                bytes[0]
            )));
        }
        let (body, stored) = bytes.split_at(bytes.len() - CHECK_LEN);
        if check(body) != stored {
            return Err(Error::Damaged("frame checksum mismatch".into()));
        }
        let count = body[1];
        let index = body[2];
        if count == 0 || index == 0 || index > count {
            return Err(Error::Invalid(format!("part number {index} of {count}")));
        }
        Ok(Frame {
            count,
            index,
            msg_id: body[3..7].try_into().expect("4 bytes"),
            chunk: body[HEAD_LEN..].to_vec(),
        })
    }

    pub fn to_text(&self) -> String {
        format!("{TEXT_PREFIX}{}", base45::encode(&self.to_bytes()))
    }

    pub fn to_qr_bytes(&self) -> Vec<u8> {
        let mut out = BYTES_PREFIX.to_vec();
        out.extend_from_slice(&self.to_bytes());
        out
    }

    pub fn label(&self) -> String {
        format!(
            "part {}/{} of message {}",
            self.index,
            self.count,
            hex(&self.msg_id)
        )
    }
}

pub fn text_len(frame_len: usize) -> usize {
    TEXT_PREFIX.len() + base45::encoded_len(frame_len)
}

pub fn bytes_len(frame_len: usize) -> usize {
    BYTES_PREFIX.len() + frame_len
}

fn from_text_exact(body: &str) -> Result<Frame> {
    Frame::from_bytes(&base45::decode(body)?)
}

pub fn from_text(text: &str) -> Result<Frame> {
    let text = text.trim_start();
    let body = text
        .strip_prefix(TEXT_PREFIX)
        .ok_or_else(|| Error::Encoding(format!("text does not start with {TEXT_PREFIX}")))?;
    let body = body.trim_end_matches(['\r', '\n']);
    match from_text_exact(body) {
        Ok(f) => Ok(f),
        Err(first) => {
            let trimmed = body.trim_end_matches(' ');
            for pad in ["", " ", "  "] {
                let candidate = format!("{trimmed}{pad}");
                if candidate != body
                    && let Ok(f) = from_text_exact(&candidate)
                {
                    return Ok(f);
                }
            }
            Err(first)
        }
    }
}

pub fn from_qr_content(content: &[u8]) -> Result<Frame> {
    if content.starts_with(TEXT_PREFIX.as_bytes()) {
        let text = std::str::from_utf8(content)
            .map_err(|_| Error::Encoding("text form is not ASCII".into()))?;
        return from_text(text);
    }
    if let Some(rest) = content.strip_prefix(BYTES_PREFIX.as_slice()) {
        return Frame::from_bytes(rest);
    }
    Err(Error::Encoding("not a qeer code".into()))
}

pub fn split(message: &[u8], parts: usize) -> Vec<Frame> {
    assert!((1..=MAX_PARTS).contains(&parts) && parts <= message.len());
    let id = message_id(message);
    let size = message.len().div_ceil(parts);
    let count = message.len().div_ceil(size) as u8;
    message
        .chunks(size)
        .enumerate()
        .map(|(i, chunk)| Frame {
            count,
            index: (i + 1) as u8,
            msg_id: id,
            chunk: chunk.to_vec(),
        })
        .collect()
}

pub fn parts_needed(message_len: usize, chunk_capacity: usize) -> usize {
    let n = message_len.div_ceil(chunk_capacity).max(1);
    let size = message_len.div_ceil(n);
    message_len.div_ceil(size)
}

pub fn join(frames: &[Frame]) -> Result<Vec<u8>> {
    let mut groups: BTreeMap<[u8; 4], Vec<&Frame>> = BTreeMap::new();
    for f in frames {
        groups.entry(f.msg_id).or_default().push(f);
    }
    if groups.is_empty() {
        return Err(Error::NoFrames);
    }
    if groups.len() > 1 {
        return Err(Error::Mixed(groups.keys().copied().collect()));
    }
    let (id, group) = groups.into_iter().next().expect("one group");
    let count = group[0].count;
    if group.iter().any(|f| f.count != count) {
        return Err(Error::Invalid(format!(
            "parts of message {} disagree on the part count",
            hex(&id)
        )));
    }
    let mut slots: Vec<Option<&Frame>> = vec![None; usize::from(count)];
    for f in group {
        let slot = &mut slots[usize::from(f.index) - 1];
        match slot {
            Some(existing) if existing.chunk != f.chunk => {
                return Err(Error::Invalid(format!(
                    "two different versions of part {} of message {}",
                    f.index,
                    hex(&id)
                )));
            }
            _ => *slot = Some(f),
        }
    }
    let missing: Vec<u8> = slots
        .iter()
        .enumerate()
        .filter(|(_, s)| s.is_none())
        .map(|(i, _)| (i + 1) as u8)
        .collect();
    if !missing.is_empty() {
        return Err(Error::Incomplete {
            msg_id: id,
            count,
            missing,
        });
    }
    let message: Vec<u8> = slots
        .into_iter()
        .flat_map(|s| s.expect("present").chunk.iter().copied())
        .collect();
    if message_id(&message) != id {
        return Err(Error::Damaged(format!(
            "reassembled message does not match its ID {}",
            hex(&id)
        )));
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_join() {
        let message: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        for parts in [1, 2, 3, 7, 255] {
            let frames = split(&message, parts);
            assert_eq!(
                frames.len(),
                parts_needed(message.len(), message.len().div_ceil(parts))
            );
            assert!(frames.iter().all(|f| usize::from(f.count) == frames.len()));
            let mut shuffled = frames.clone();
            shuffled.reverse();
            assert_eq!(join(&shuffled).unwrap(), message);
            for f in &frames {
                assert_eq!(Frame::from_bytes(&f.to_bytes()).unwrap(), *f);
                assert_eq!(from_text(&f.to_text()).unwrap(), *f);
                assert_eq!(from_qr_content(&f.to_qr_bytes()).unwrap(), *f);
            }
        }
    }

    #[test]
    fn missing_and_damaged() {
        let message = vec![42u8; 300];
        let frames = split(&message, 3);
        match join(&frames[..2]) {
            Err(Error::Incomplete { missing, .. }) => assert_eq!(missing, vec![3]),
            other => panic!("{other:?}"),
        }
        let mut bytes = frames[0].to_bytes();
        bytes[10] ^= 1;
        assert!(matches!(Frame::from_bytes(&bytes), Err(Error::Damaged(_))));
    }

    #[test]
    fn trailing_space_recovery() {
        for n in 20..60u8 {
            let frame = Frame {
                count: 1,
                index: 1,
                msg_id: [n, 1, 2, 3],
                chunk: vec![n; usize::from(n)],
            };
            let text = frame.to_text();
            let stripped = text.trim_end_matches(' ');
            assert_eq!(from_text(stripped).unwrap(), frame);
        }
    }

    #[test]
    fn parts_needed_balanced() {
        assert_eq!(parts_needed(100, 100), 1);
        assert_eq!(parts_needed(101, 100), 2);
        assert_eq!(parts_needed(1000, 100), 10);
        assert_eq!(parts_needed(1001, 100), 11);
    }
}
