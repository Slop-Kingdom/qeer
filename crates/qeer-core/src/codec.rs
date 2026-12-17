use std::io::{Read, Write};

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    None,
    Brotli,
}

const BROTLI_QUALITY: u32 = 11;
const BROTLI_WINDOW: u32 = 24;

impl Codec {
    pub fn id(self) -> u8 {
        match self {
            Codec::None => 0,
            Codec::Brotli => 1,
        }
    }

    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            0 => Ok(Codec::None),
            1 => Ok(Codec::Brotli),
            other => Err(Error::Unsupported(format!(
                "codec {other}; a newer qeer is needed"
            ))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Codec::None => "none",
            Codec::Brotli => "brotli",
        }
    }

    pub fn encode(self, data: &[u8]) -> Vec<u8> {
        match self {
            Codec::None => data.to_vec(),
            Codec::Brotli => {
                let mut writer =
                    brotli::CompressorWriter::new(Vec::new(), 4096, BROTLI_QUALITY, BROTLI_WINDOW);
                writer
                    .write_all(data)
                    .expect("writing to memory cannot fail");
                writer.into_inner()
            }
        }
    }

    pub fn decode(self, data: &[u8], limit: u64) -> Result<Vec<u8>> {
        match self {
            Codec::None => {
                if data.len() as u64 > limit {
                    return Err(Error::Limit(format!(
                        "stored data is larger than {limit} bytes"
                    )));
                }
                Ok(data.to_vec())
            }
            Codec::Brotli => {
                let mut out = Vec::new();
                brotli::Decompressor::new(data, 4096)
                    .take(limit.saturating_add(1))
                    .read_to_end(&mut out)
                    .map_err(|e| Error::Encoding(format!("Brotli stream: {e}")))?;
                if out.len() as u64 > limit {
                    return Err(Error::Limit(format!(
                        "decompressed data is larger than {limit} bytes"
                    )));
                }
                Ok(out)
            }
        }
    }
}

pub fn best(data: &[u8], compress: bool) -> (Codec, Vec<u8>) {
    if compress && !data.is_empty() {
        let packed = Codec::Brotli.encode(data);
        if packed.len() < data.len() {
            return (Codec::Brotli, packed);
        }
    }
    (Codec::None, data.to_vec())
}
