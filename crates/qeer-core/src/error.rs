use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Encoding(String),
    Damaged(String),
    Incomplete {
        msg_id: [u8; 4],
        count: u8,
        missing: Vec<u8>,
    },
    Mixed(Vec<[u8; 4]>),
    NoFrames,
    Unsupported(String),
    WrongPassword,
    Tampered,
    PasswordRequired,
    Limit(String),
    Invalid(String),
    Capacity(String),
    Kdf(String),
    Random(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Encoding(m) => write!(f, "not valid qeer data: {m}"),
            Error::Damaged(m) => write!(f, "damaged code: {m}"),
            Error::Incomplete {
                msg_id,
                count,
                missing,
            } => {
                let list: Vec<String> = missing.iter().map(|i| i.to_string()).collect();
                write!(
                    f,
                    "message {} is incomplete: missing part(s) {} of {}",
                    hex(msg_id),
                    list.join(", "),
                    count
                )
            }
            Error::Mixed(ids) => {
                let list: Vec<String> = ids.iter().map(|i| hex(i)).collect();
                write!(
                    f,
                    "codes from several messages were given: {}",
                    list.join(", ")
                )
            }
            Error::NoFrames => write!(f, "no qeer codes found"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::WrongPassword => write!(f, "wrong password"),
            Error::Tampered => write!(
                f,
                "the password is right but the data failed authentication: it was altered after it was made"
            ),
            Error::PasswordRequired => write!(f, "a password is required"),
            Error::Limit(m) => write!(f, "limit exceeded: {m}"),
            Error::Invalid(m) => write!(f, "invalid: {m}"),
            Error::Capacity(m) => write!(f, "does not fit: {m}"),
            Error::Kdf(m) => write!(f, "key derivation failed: {m}"),
            Error::Random(m) => write!(f, "system random generator failed: {m}"),
        }
    }
}

impl std::error::Error for Error {}
