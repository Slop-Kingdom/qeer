use crate::error::{Error, Result};
use crate::payload::{self, Contents};
use crate::suite::{self, Limits, Sealer, SuiteHeader, SuiteKind};

pub const MAGIC: [u8; 2] = *b"QE";
pub const VERSION: u8 = 1;
pub const PREFIX_LEN: usize = 4;

pub fn prefix(kind: SuiteKind) -> [u8; PREFIX_LEN] {
    [MAGIC[0], MAGIC[1], VERSION, kind.id()]
}

pub fn overhead(kind: SuiteKind) -> usize {
    PREFIX_LEN + kind.header_len() + kind.tag_len()
}

pub fn seal(sealer: &Sealer, payload: &[u8]) -> Vec<u8> {
    sealer.seal(&prefix(sealer.kind()), payload)
}

#[derive(Debug, Clone)]
pub struct Message {
    bytes: Vec<u8>,
    pub suite: SuiteHeader,
    header_len: usize,
}

impl Message {
    pub fn parse(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < PREFIX_LEN || bytes[..2] != MAGIC {
            return Err(Error::Encoding(
                "message does not start with the qeer magic".into(),
            ));
        }
        if bytes[2] != VERSION {
            return Err(Error::Unsupported(format!(
                "message version {}; a newer qeer is needed",
                bytes[2]
            )));
        }
        let kind = SuiteKind::from_id(bytes[3])?;
        let header_len = PREFIX_LEN + kind.header_len();
        if bytes.len() < header_len + kind.tag_len() {
            return Err(Error::Invalid("message is shorter than its header".into()));
        }
        let suite = SuiteHeader::parse(kind, &bytes[PREFIX_LEN..header_len])?;
        Ok(Message {
            bytes,
            suite,
            header_len,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn needs_password(&self) -> bool {
        self.suite.kind().encrypted()
    }

    pub fn open(&self, password: Option<&[u8]>, limits: &Limits) -> Result<Contents> {
        let (aad, body) = self.bytes.split_at(self.header_len);
        let payload = suite::open(&self.suite, aad, body, password, limits)?;
        payload::decode(&payload, limits.max_output)
    }
}
