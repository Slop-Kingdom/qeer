pub mod plain;
pub mod s1;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
pub use s1::Argon2Cost;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteKind {
    Plain,
    S1,
}

impl SuiteKind {
    pub const DEFAULT: SuiteKind = SuiteKind::S1;

    pub fn id(self) -> u8 {
        match self {
            SuiteKind::Plain => plain::ID,
            SuiteKind::S1 => s1::ID,
        }
    }

    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            plain::ID => Ok(SuiteKind::Plain),
            s1::ID => Ok(SuiteKind::S1),
            other => Err(Error::Unsupported(format!(
                "suite {other}; a newer qeer is needed"
            ))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SuiteKind::Plain => plain::NAME,
            SuiteKind::S1 => s1::NAME,
        }
    }

    pub fn header_len(self) -> usize {
        match self {
            SuiteKind::Plain => plain::HEADER_LEN,
            SuiteKind::S1 => s1::HEADER_LEN,
        }
    }

    pub fn tag_len(self) -> usize {
        match self {
            SuiteKind::Plain => plain::TAG_LEN,
            SuiteKind::S1 => s1::TAG_LEN,
        }
    }

    pub fn encrypted(self) -> bool {
        match self {
            SuiteKind::Plain => false,
            SuiteKind::S1 => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SuiteHeader {
    Plain,
    S1(s1::Header),
}

impl SuiteHeader {
    pub fn parse(kind: SuiteKind, bytes: &[u8]) -> Result<Self> {
        match kind {
            SuiteKind::Plain => Ok(SuiteHeader::Plain),
            SuiteKind::S1 => Ok(SuiteHeader::S1(s1::Header::parse(bytes)?)),
        }
    }

    pub fn kind(&self) -> SuiteKind {
        match self {
            SuiteHeader::Plain => SuiteKind::Plain,
            SuiteHeader::S1(_) => SuiteKind::S1,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            SuiteHeader::Plain => "plain (not encrypted), BLAKE3 integrity hash".into(),
            SuiteHeader::S1(h) => format!(
                "{} → BLAKE3 subkeys → XChaCha20-Poly1305, key commitment",
                h.cost.describe()
            ),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_kdf_memory_kib: u64,
    pub max_kdf_passes: u32,
    pub max_output: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_kdf_memory_kib: 4 << 20,
            max_kdf_passes: 64,
            max_output: 1 << 30,
        }
    }
}

pub enum Protection<'a> {
    Plain,
    S1 {
        password: &'a [u8],
        cost: Argon2Cost,
    },
}

impl Protection<'_> {
    pub fn kind(&self) -> SuiteKind {
        match self {
            Protection::Plain => SuiteKind::Plain,
            Protection::S1 { .. } => SuiteKind::S1,
        }
    }
}

pub enum Sealer {
    Plain,
    S1(s1::Sealer),
}

pub fn random_salt() -> Result<[u8; 32]> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|e| Error::Random(e.to_string()))?;
    Ok(salt)
}

impl Sealer {
    pub fn new(protection: &Protection) -> Result<Self> {
        Self::with_salt(protection, random_salt()?)
    }

    pub fn with_salt(protection: &Protection, salt: [u8; 32]) -> Result<Self> {
        match protection {
            Protection::Plain => Ok(Sealer::Plain),
            Protection::S1 { password, cost } => {
                if password.is_empty() {
                    return Err(Error::Invalid("the password is empty".into()));
                }
                Ok(Sealer::S1(s1::Sealer::new(password, *cost, salt)?))
            }
        }
    }

    pub fn kind(&self) -> SuiteKind {
        match self {
            Sealer::Plain => SuiteKind::Plain,
            Sealer::S1(_) => SuiteKind::S1,
        }
    }

    pub fn seal(&self, prefix: &[u8], payload: &[u8]) -> Vec<u8> {
        match self {
            Sealer::Plain => plain::seal(prefix, payload),
            Sealer::S1(s) => s.seal(prefix, payload),
        }
    }
}

pub fn open(
    header: &SuiteHeader,
    aad: &[u8],
    body: &[u8],
    password: Option<&[u8]>,
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>> {
    match header {
        SuiteHeader::Plain => plain::open(aad, body),
        SuiteHeader::S1(h) => {
            let password = password.ok_or(Error::PasswordRequired)?;
            s1::open(h, aad, body, password, limits)
        }
    }
}
