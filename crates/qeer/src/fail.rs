use std::fmt;

use qeer_core::Error;

pub const EXIT_ERROR: u8 = 1;
pub const EXIT_WRONG_PASSWORD: u8 = 3;
pub const EXIT_DAMAGED: u8 = 4;

#[derive(Debug)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

pub type Outcome<T> = Result<T, Failure>;

impl Failure {
    pub fn new(message: impl Into<String>) -> Self {
        Failure {
            code: EXIT_ERROR,
            message: message.into(),
        }
    }

    pub fn damaged(message: impl Into<String>) -> Self {
        Failure {
            code: EXIT_DAMAGED,
            message: message.into(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match e {
            Error::WrongPassword => EXIT_WRONG_PASSWORD,
            Error::Damaged(_)
            | Error::Incomplete { .. }
            | Error::NoFrames
            | Error::Mixed(_)
            | Error::Tampered => EXIT_DAMAGED,
            _ => EXIT_ERROR,
        };
        Failure {
            code,
            message: e.to_string(),
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure::new(message)
    }
}

pub fn io(context: impl fmt::Display) -> impl FnOnce(std::io::Error) -> Failure {
    move |e| Failure::new(format!("{context}: {e}"))
}

pub fn thousands(v: u64) -> String {
    let digits = v.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub struct Say {
    pub quiet: bool,
}

impl Say {
    pub fn info(&self, s: impl AsRef<str>) {
        if !self.quiet {
            eprintln!("{}", s.as_ref());
        }
    }

    pub fn warn(&self, s: impl AsRef<str>) {
        eprintln!("warning: {}", s.as_ref());
    }
}
