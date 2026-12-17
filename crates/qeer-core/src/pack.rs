use std::collections::HashMap;

use crate::codec::{self, Codec};
use crate::error::{Error, Result};
use crate::frame::{self, Frame};
use crate::message;
use crate::payload::{self, Meta};
use crate::suite::{Sealer, SuiteKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    Split,
    Truncate,
    Fail,
}

pub struct Input<'a> {
    pub data: &'a [u8],
    pub meta: Meta,
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub suite: SuiteKind,
    pub compress: bool,
    pub frame_capacity: usize,
    pub max_parts: usize,
    pub overflow: Overflow,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub stored: usize,
    pub codec: Codec,
    pub coded: Vec<u8>,
    pub truncated: bool,
    pub message_len: usize,
    pub parts: usize,
    pub chunk_capacity: usize,
}

struct Sizer<'a> {
    data: &'a [u8],
    compress: bool,
    fixed: usize,
    cache: HashMap<usize, (Codec, Vec<u8>)>,
}

impl Sizer<'_> {
    fn coded(&mut self, n: usize) -> &(Codec, Vec<u8>) {
        let data = self.data;
        let compress = self.compress;
        self.cache
            .entry(n)
            .or_insert_with(|| codec::best(&data[..n], compress))
    }

    fn size(&mut self, n: usize) -> usize {
        let fixed = self.fixed;
        fixed + self.coded(n).1.len()
    }
}

pub fn plan(input: &Input, opts: &Options) -> Result<Plan> {
    if opts.frame_capacity <= frame::OVERHEAD {
        return Err(Error::Capacity(
            "a single QR code at these settings cannot even hold the frame header".into(),
        ));
    }
    let chunk_capacity = opts.frame_capacity - frame::OVERHEAD;
    let allowed = match opts.overflow {
        Overflow::Split => opts.max_parts.clamp(1, frame::MAX_PARTS),
        Overflow::Truncate | Overflow::Fail => 1,
    };
    let capacity = chunk_capacity * allowed;
    let fixed = message::overhead(opts.suite) + payload::fixed_len(&input.meta);
    let mut sizer = Sizer {
        data: input.data,
        compress: opts.compress,
        fixed,
        cache: HashMap::new(),
    };
    let full = input.data.len();
    let complete = full as u64 == input.meta.total_size;

    if sizer.size(0) > capacity {
        return Err(Error::Capacity(format!(
            "even an empty payload needs {} bytes but {} parts hold {}",
            sizer.size(0),
            allowed,
            capacity
        )));
    }

    let stored = if opts.overflow == Overflow::Fail {
        let size = sizer.size(full);
        if size > capacity || !complete {
            let needed = frame::parts_needed(size, chunk_capacity);
            return Err(Error::Capacity(format!(
                "the input needs {size} bytes ({needed} QR codes at these settings) but one code holds {chunk_capacity}; use --overflow split or truncate"
            )));
        }
        full
    } else {
        let mut lo = 0usize;
        let mut hi: Option<usize> = None;
        let mut probe = capacity
            .saturating_sub(fixed)
            .clamp(1, full.max(1))
            .min(full);
        loop {
            if sizer.size(probe) <= capacity {
                lo = probe;
                if probe >= full {
                    break;
                }
                probe = probe.saturating_mul(2).min(full);
            } else {
                hi = Some(probe);
                break;
            }
        }
        if let Some(mut hi) = hi {
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if sizer.size(mid) <= capacity {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
        }
        lo
    };

    let message_len = sizer.size(stored);
    let (codec, coded) = sizer.coded(stored).clone();
    let truncated = stored < full || !complete;
    let parts = frame::parts_needed(message_len, chunk_capacity);
    Ok(Plan {
        stored,
        codec,
        coded,
        truncated,
        message_len,
        parts,
        chunk_capacity,
    })
}

pub fn build(input: &Input, plan: &Plan, sealer: &Sealer) -> Vec<Frame> {
    let payload = payload::encode(plan.codec, plan.truncated, &input.meta, &plan.coded);
    let message = message::seal(sealer, &payload);
    debug_assert_eq!(message.len(), plan.message_len);
    frame::split(&message, plan.parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::{Limits, Protection};

    fn noise(n: usize, mut x: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn meta(data: &[u8]) -> Meta {
        Meta {
            total_size: data.len() as u64,
            content_hash: *blake3::hash(data).as_bytes(),
            name: Some("t.txt".into()),
        }
    }

    fn reopen(frames: &[Frame]) -> payload::Contents {
        let message = frame::join(frames).unwrap();
        message::Message::parse(message)
            .unwrap()
            .open(None, &Limits::default())
            .unwrap()
    }

    #[test]
    fn fits_whole() {
        let data = b"hello hello hello hello hello".repeat(10);
        let input = Input {
            data: &data,
            meta: meta(&data),
        };
        let opts = Options {
            suite: SuiteKind::Plain,
            compress: true,
            frame_capacity: 500,
            max_parts: 1,
            overflow: Overflow::Truncate,
        };
        let plan = plan(&input, &opts).unwrap();
        assert!(!plan.truncated);
        assert_eq!(plan.codec, Codec::Brotli);
        let frames = build(&input, &plan, &Sealer::new(&Protection::Plain).unwrap());
        let contents = reopen(&frames);
        assert_eq!(&contents.data[..], &data[..]);
    }

    #[test]
    fn truncates_to_capacity() {
        let data = noise(20_000, 0x9E3779B97F4A7C15);
        let input = Input {
            data: &data,
            meta: meta(&data),
        };
        let opts = Options {
            suite: SuiteKind::Plain,
            compress: true,
            frame_capacity: 1000,
            max_parts: 1,
            overflow: Overflow::Truncate,
        };
        let plan = plan(&input, &opts).unwrap();
        assert!(plan.truncated);
        assert_eq!(plan.parts, 1);
        assert!(plan.message_len + frame::OVERHEAD <= 1000);
        assert!(plan.message_len + frame::OVERHEAD >= 999);
        let frames = build(&input, &plan, &Sealer::new(&Protection::Plain).unwrap());
        let contents = reopen(&frames);
        assert!(contents.truncated);
        assert_eq!(&contents.data[..], &data[..plan.stored]);
    }

    #[test]
    fn splits() {
        let data = noise(5_000, 0xD1B54A32D192ED03);
        let input = Input {
            data: &data,
            meta: meta(&data),
        };
        let opts = Options {
            suite: SuiteKind::Plain,
            compress: true,
            frame_capacity: 800,
            max_parts: 16,
            overflow: Overflow::Split,
        };
        let plan = plan(&input, &opts).unwrap();
        assert!(!plan.truncated);
        assert!(plan.parts > 1);
        let frames = build(&input, &plan, &Sealer::new(&Protection::Plain).unwrap());
        assert!(frames.iter().all(|f| f.to_bytes().len() <= 800));
        assert_eq!(&reopen(&frames).data[..], &data[..]);
    }

    #[test]
    fn fail_reports() {
        let huge = noise(5_000, 42);
        let input = Input {
            data: &huge,
            meta: meta(&huge),
        };
        let opts = Options {
            suite: SuiteKind::Plain,
            compress: false,
            frame_capacity: 300,
            max_parts: 1,
            overflow: Overflow::Fail,
        };
        assert!(matches!(plan(&input, &opts), Err(Error::Capacity(_))));
    }
}
