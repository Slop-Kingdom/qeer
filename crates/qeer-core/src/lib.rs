pub mod base32;
pub mod base45;
pub mod codec;
pub mod error;
pub mod frame;
pub mod message;
pub mod pack;
pub mod password;
pub mod payload;
pub mod suite;
pub mod typed;

pub use error::{Error, Result, hex};
pub use frame::Frame;

pub fn scan_text(input: &str) -> Vec<Result<Frame>> {
    let mut out: Vec<Result<Frame>> = input
        .lines()
        .filter_map(|line| line.find(frame::TEXT_PREFIX).map(|at| &line[at..]))
        .map(frame::from_text)
        .collect();
    out.extend(typed::parse(input));
    out
}
