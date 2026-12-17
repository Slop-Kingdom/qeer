use zeroize::Zeroizing;

use crate::codec::Codec;
use crate::error::{Error, Result};

const FLAG_TRUNCATED: u8 = 0b01;
const FLAG_NAME: u8 = 0b10;
pub const MAX_NAME: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub total_size: u64,
    pub content_hash: [u8; 32],
    pub name: Option<String>,
}

#[derive(Debug)]
pub struct Contents {
    pub meta: Meta,
    pub truncated: bool,
    pub codec: Codec,
    pub data: Zeroizing<Vec<u8>>,
}

pub fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

pub fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn get_varint(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for i in 0..10 {
        let b = *bytes
            .get(*pos)
            .ok_or_else(|| Error::Invalid("payload ends inside a varint".into()))?;
        *pos += 1;
        let part = u64::from(b & 0x7F);
        if i == 9 && b > 1 {
            return Err(Error::Invalid("varint overflows 64 bits".into()));
        }
        value |= part << (7 * i);
        if b & 0x80 == 0 {
            if i > 0 && b == 0 {
                return Err(Error::Invalid("varint is not in shortest form".into()));
            }
            return Ok(value);
        }
    }
    Err(Error::Invalid("varint is longer than 10 bytes".into()))
}

pub fn clean_name(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut cut = base.len().min(MAX_NAME);
    while !base.is_char_boundary(cut) {
        cut -= 1;
    }
    let base = &base[..cut];
    if base.is_empty() || base == "." || base == ".." {
        None
    } else {
        Some(base.to_string())
    }
}

pub fn fixed_len(meta: &Meta) -> usize {
    let name = meta
        .name
        .as_ref()
        .map(|n| varint_len(n.len() as u64) + n.len())
        .unwrap_or(0);
    2 + varint_len(meta.total_size) + 32 + name
}

pub fn encode(codec: Codec, truncated: bool, meta: &Meta, coded: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fixed_len(meta) + coded.len());
    out.push(codec.id());
    let mut flags = 0u8;
    if truncated {
        flags |= FLAG_TRUNCATED;
    }
    if meta.name.is_some() {
        flags |= FLAG_NAME;
    }
    out.push(flags);
    put_varint(&mut out, meta.total_size);
    out.extend_from_slice(&meta.content_hash);
    if let Some(name) = &meta.name {
        put_varint(&mut out, name.len() as u64);
        out.extend_from_slice(name.as_bytes());
    }
    out.extend_from_slice(coded);
    out
}

pub fn decode(bytes: &[u8], max_output: u64) -> Result<Contents> {
    if bytes.len() < 2 {
        return Err(Error::Invalid("payload is too short".into()));
    }
    let codec = Codec::from_id(bytes[0])?;
    let flags = bytes[1];
    if flags & !(FLAG_TRUNCATED | FLAG_NAME) != 0 {
        return Err(Error::Unsupported(format!(
            "payload flags {flags:#04x}; a newer qeer is needed"
        )));
    }
    let truncated = flags & FLAG_TRUNCATED != 0;
    let mut pos = 2;
    let total_size = get_varint(bytes, &mut pos)?;
    let content_hash: [u8; 32] = bytes
        .get(pos..pos + 32)
        .ok_or_else(|| Error::Invalid("payload ends inside the content hash".into()))?
        .try_into()
        .expect("slice has 32 bytes");
    pos += 32;
    let name = if flags & FLAG_NAME != 0 {
        let len = get_varint(bytes, &mut pos)? as usize;
        if len > MAX_NAME {
            return Err(Error::Invalid("name is longer than 255 bytes".into()));
        }
        let raw = bytes
            .get(pos..pos + len)
            .ok_or_else(|| Error::Invalid("payload ends inside the name".into()))?;
        pos += len;
        Some(
            String::from_utf8(raw.to_vec())
                .map_err(|_| Error::Invalid("name is not UTF-8".into()))?,
        )
    } else {
        None
    };
    let limit = total_size.min(max_output);
    let data = Zeroizing::new(codec.decode(&bytes[pos..], limit).map_err(|e| match e {
        Error::Limit(_) if total_size > max_output => Error::Limit(format!(
            "the original is {total_size} bytes, above the output limit of {max_output}"
        )),
        Error::Limit(_) => Error::Invalid("stored data is larger than the recorded size".into()),
        other => other,
    })?);
    let len = data.len() as u64;
    if truncated {
        if len >= total_size {
            return Err(Error::Invalid(
                "truncated flag set but the data is complete".into(),
            ));
        }
    } else {
        if len != total_size {
            return Err(Error::Invalid(format!(
                "recorded size {total_size} but {len} bytes were stored"
            )));
        }
        if blake3::hash(&data).as_bytes() != &content_hash {
            return Err(Error::Invalid(
                "content hash does not match the decoded data".into(),
            ));
        }
    }
    Ok(Contents {
        meta: Meta {
            total_size,
            content_hash,
            name,
        },
        truncated,
        codec,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        for v in [0u64, 1, 127, 128, 300, 16383, 16384, u64::MAX] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            assert_eq!(out.len(), varint_len(v));
            let mut pos = 0;
            assert_eq!(get_varint(&out, &mut pos).unwrap(), v);
            assert_eq!(pos, out.len());
        }
        let mut pos = 0;
        assert!(get_varint(&[0x80, 0x00], &mut pos).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(clean_name("/etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(clean_name("..\\x.txt").as_deref(), Some("x.txt"));
        assert_eq!(clean_name("dir/"), None);
        assert_eq!(clean_name(".."), None);
    }
}
