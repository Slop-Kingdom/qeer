use crate::error::{Error, Result};

pub const ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

pub fn encoded_len(n: usize) -> usize {
    n / 2 * 3 + n % 2 * 2
}

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_len(data.len()));
    let mut pairs = data.chunks_exact(2);
    for pair in &mut pairs {
        let mut n = (u32::from(pair[0]) << 8) | u32::from(pair[1]);
        for _ in 0..3 {
            out.push(char::from(ALPHABET[(n % 45) as usize]));
            n /= 45;
        }
    }
    if let [b] = pairs.remainder() {
        let n = u32::from(*b);
        out.push(char::from(ALPHABET[(n % 45) as usize]));
        out.push(char::from(ALPHABET[(n / 45) as usize]));
    }
    out
}

fn value(c: u8) -> Result<u32> {
    ALPHABET
        .iter()
        .position(|&a| a == c)
        .map(|p| p as u32)
        .ok_or_else(|| Error::Encoding(format!("invalid Base45 character {:?}", char::from(c))))
}

pub fn decode(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 3 == 1 {
        return Err(Error::Encoding("invalid Base45 length".into()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 3 * 2 + 1);
    for group in bytes.chunks(3) {
        let mut n = 0u32;
        let mut weight = 1u32;
        for &c in group {
            n += value(c)? * weight;
            weight *= 45;
        }
        if group.len() == 3 {
            if n > 0xFFFF {
                return Err(Error::Encoding("Base45 group out of range".into()));
            }
            out.push((n >> 8) as u8);
            out.push(n as u8);
        } else {
            if n > 0xFF {
                return Err(Error::Encoding("Base45 group out of range".into()));
            }
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9285_examples() {
        assert_eq!(encode(b"AB"), "BB8");
        assert_eq!(encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(encode(b"base-45"), "UJCLQE7W581");
        assert_eq!(decode("QED8WEX0").unwrap(), b"ietf!");
        assert!(decode("GGW").is_err());
        assert!(decode("ZZZZ").is_err());
    }

    #[test]
    fn round_trip() {
        for n in 0..64usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let text = encode(&data);
            assert_eq!(text.len(), encoded_len(n));
            assert_eq!(decode(&text).unwrap(), data);
        }
    }
}
