use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const ID: u8 = 0;
pub const NAME: &str = "plain";
pub const HEADER_LEN: usize = 0;
pub const TAG_LEN: usize = 32;

fn tag(header: &[u8], payload: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header);
    hasher.update(payload);
    hasher.finalize()
}

pub fn seal(prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(prefix.len() + payload.len() + TAG_LEN);
    message.extend_from_slice(prefix);
    message.extend_from_slice(payload);
    message.extend_from_slice(tag(prefix, payload).as_bytes());
    message
}

pub fn open(header: &[u8], body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if body.len() < TAG_LEN {
        return Err(Error::Invalid(
            "plain message is shorter than its hash".into(),
        ));
    }
    let (payload, stored) = body.split_at(body.len() - TAG_LEN);
    let stored: [u8; 32] = stored.try_into().expect("32 bytes");
    if tag(header, payload) != blake3::Hash::from(stored) {
        return Err(Error::Damaged(
            "the integrity hash of the plain message does not match".into(),
        ));
    }
    Ok(Zeroizing::new(payload.to_vec()))
}
