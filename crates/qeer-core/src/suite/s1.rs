use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::suite::Limits;

pub const ID: u8 = 1;
pub const NAME: &str = "argon2id-blake3-xchacha20poly1305";
pub const HEADER_LEN: usize = 3 + 32 + 32;
pub const TAG_LEN: usize = 16;

const CTX_KEY: &str = "qeer 2026-12-17 suite 1 encryption key";
const CTX_NONCE: &str = "qeer 2026-12-17 suite 1 nonce";
const CTX_COMMIT: &str = "qeer 2026-12-17 suite 1 key commitment";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Cost {
    pub m_log2: u8,
    pub passes: u8,
    pub lanes: u8,
}

impl Argon2Cost {
    pub const LOW: Argon2Cost = Argon2Cost {
        m_log2: 18,
        passes: 3,
        lanes: 4,
    };
    pub const DEFAULT: Argon2Cost = Argon2Cost {
        m_log2: 20,
        passes: 3,
        lanes: 4,
    };
    pub const HIGH: Argon2Cost = Argon2Cost {
        m_log2: 21,
        passes: 4,
        lanes: 4,
    };
    pub const PARANOID: Argon2Cost = Argon2Cost {
        m_log2: 22,
        passes: 6,
        lanes: 4,
    };
    pub const MIN_ENCODE_M_LOG2: u8 = 16;

    pub fn memory_kib(&self) -> u64 {
        1u64 << self.m_log2
    }

    pub fn check(&self) -> Result<()> {
        if self.m_log2 > 31 {
            return Err(Error::Invalid("Argon2 memory above 2^31 KiB".into()));
        }
        if self.passes == 0 || self.lanes == 0 {
            return Err(Error::Invalid(
                "Argon2 passes and lanes must be at least 1".into(),
            ));
        }
        if self.memory_kib() < 8 * u64::from(self.lanes) {
            return Err(Error::Invalid(
                "Argon2 memory must be at least 8 KiB per lane".into(),
            ));
        }
        Ok(())
    }

    pub fn check_for_encoding(&self) -> Result<()> {
        self.check()?;
        if self.m_log2 < Self::MIN_ENCODE_M_LOG2 {
            return Err(Error::Invalid(
                "refusing to encrypt with less than 64 MiB of Argon2 memory".into(),
            ));
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        let kib = self.memory_kib();
        let memory = if kib >= 1 << 20 {
            format!("{} GiB", kib >> 20)
        } else if kib >= 1 << 10 {
            format!("{} MiB", kib >> 10)
        } else {
            format!("{kib} KiB")
        };
        format!(
            "Argon2id {memory}, {} pass{}, {} lane{}",
            self.passes,
            if self.passes == 1 { "" } else { "es" },
            self.lanes,
            if self.lanes == 1 { "" } else { "s" }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub cost: Argon2Cost,
    pub salt: [u8; 32],
    pub commit: [u8; 32],
}

impl Header {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HEADER_LEN {
            return Err(Error::Invalid("suite 1 header has the wrong length".into()));
        }
        let cost = Argon2Cost {
            m_log2: bytes[0],
            passes: bytes[1],
            lanes: bytes[2],
        };
        cost.check()?;
        Ok(Header {
            cost,
            salt: bytes[3..35].try_into().expect("32 bytes"),
            commit: bytes[35..67].try_into().expect("32 bytes"),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(self.cost.m_log2);
        out.push(self.cost.passes);
        out.push(self.cost.lanes);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.commit);
    }
}

struct Keys {
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 24],
    commit: [u8; 32],
}

fn derive(password: &[u8], cost: Argon2Cost, salt: &[u8; 32]) -> Result<Keys> {
    cost.check()?;
    let params = Params::new(
        u32::try_from(cost.memory_kib()).map_err(|_| Error::Invalid("memory too large".into()))?,
        u32::from(cost.passes),
        u32::from(cost.lanes),
        Some(32),
    )
    .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut ikm = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, ikm.as_mut())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    let key = Zeroizing::new(blake3::derive_key(CTX_KEY, ikm.as_ref()));
    let nonce_full = Zeroizing::new(blake3::derive_key(CTX_NONCE, ikm.as_ref()));
    let nonce: [u8; 24] = nonce_full[..24].try_into().expect("24 bytes");
    let commit = blake3::derive_key(CTX_COMMIT, ikm.as_ref());
    Ok(Keys { key, nonce, commit })
}

fn cipher(keys: &Keys) -> XChaCha20Poly1305 {
    let mut key = Key::default();
    key.copy_from_slice(keys.key.as_ref());
    let cipher = XChaCha20Poly1305::new(&key);
    key.zeroize();
    cipher
}

pub struct Sealer {
    header: Header,
    keys: Keys,
}

impl Sealer {
    pub fn new(password: &[u8], cost: Argon2Cost, salt: [u8; 32]) -> Result<Self> {
        let keys = derive(password, cost, &salt)?;
        Ok(Sealer {
            header: Header {
                cost,
                salt,
                commit: keys.commit,
            },
            keys,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn seal(&self, prefix: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut message = prefix.to_vec();
        self.header.write(&mut message);
        let sealed = cipher(&self.keys)
            .encrypt(
                &XNonce::from(self.keys.nonce),
                Payload {
                    msg: payload,
                    aad: &message,
                },
            )
            .expect("XChaCha20-Poly1305 encryption of an in-memory buffer cannot fail");
        message.extend_from_slice(&sealed);
        message
    }
}

pub fn open(
    header: &Header,
    aad: &[u8],
    body: &[u8],
    password: &[u8],
    limits: &Limits,
) -> Result<Zeroizing<Vec<u8>>> {
    if header.cost.memory_kib() > limits.max_kdf_memory_kib {
        return Err(Error::Limit(format!(
            "this code needs {}, more memory than the limit of {} MiB; raise --max-memory if you trust it",
            header.cost.describe(),
            limits.max_kdf_memory_kib >> 10
        )));
    }
    if u32::from(header.cost.passes) > limits.max_kdf_passes {
        return Err(Error::Limit(format!(
            "this code asks for {} Argon2 passes, above the limit of {}",
            header.cost.passes, limits.max_kdf_passes
        )));
    }
    if body.len() < TAG_LEN {
        return Err(Error::Invalid("ciphertext is shorter than its tag".into()));
    }
    let keys = derive(password, header.cost, &header.salt)?;
    if blake3::Hash::from(keys.commit) != blake3::Hash::from(header.commit) {
        return Err(Error::WrongPassword);
    }
    cipher(&keys)
        .decrypt(&XNonce::from(keys.nonce), Payload { msg: body, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Tampered)
}
