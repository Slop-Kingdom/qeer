use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub fn normalize(password: &str) -> Zeroizing<Vec<u8>> {
    let nfc: Zeroizing<String> = Zeroizing::new(password.nfc().collect());
    Zeroizing::new(nfc.as_bytes().to_vec())
}

pub fn from_file_bytes(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let trimmed = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| Error::Invalid("the password file is not UTF-8".into()))?;
    Ok(normalize(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfc_and_newlines() {
        assert_eq!(&normalize("e\u{301}")[..], "\u{e9}".as_bytes());
        assert_eq!(&from_file_bytes(b"pw\r\n").unwrap()[..], b"pw");
        assert_eq!(&from_file_bytes(b"pw\n\n").unwrap()[..], b"pw\n");
    }
}
