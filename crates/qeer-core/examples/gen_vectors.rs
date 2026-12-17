use std::fmt::Write as _;
use std::path::Path;

use qeer_core::codec::{self, Codec};
use qeer_core::payload::{self, Meta};
use qeer_core::suite::{Argon2Cost, Protection, Sealer};
use qeer_core::{frame, hex, message, password, typed};

struct Spec {
    file: &'static str,
    description: &'static str,
    password: Option<&'static str>,
    salt_start: u8,
    name: Option<&'static str>,
    original: Vec<u8>,
    stored: usize,
    compress: bool,
    parts: usize,
}

const COST: Argon2Cost = Argon2Cost {
    m_log2: 10,
    passes: 1,
    lanes: 1,
};

fn text(n: usize) -> Vec<u8> {
    let line = b"The quick brown fox jumps over the lazy dog. 0123456789\n";
    line.iter().copied().cycle().take(n).collect()
}

fn generate(spec: &Spec) -> String {
    let meta = Meta {
        total_size: spec.original.len() as u64,
        content_hash: *blake3::hash(&spec.original).as_bytes(),
        name: spec.name.map(String::from),
    };
    let stored = &spec.original[..spec.stored];
    let truncated = spec.stored < spec.original.len();
    let (codec, coded) = codec::best(stored, spec.compress);
    let payload = payload::encode(codec, truncated, &meta, &coded);
    let salt: [u8; 32] = core::array::from_fn(|i| spec.salt_start.wrapping_add(i as u8));
    let secret = spec.password.map(password::normalize);
    let protection = match &secret {
        Some(s) => Protection::S1 {
            password: s,
            cost: COST,
        },
        None => Protection::Plain,
    };
    let sealer = Sealer::with_salt(&protection, salt).expect("sealer");
    let msg = message::seal(&sealer, &payload);
    let frames = frame::split(&msg, spec.parts);
    let mut out = String::new();
    let _ = writeln!(out, "description: {}", spec.description);
    let _ = writeln!(out, "suite: {}", sealer.kind().id());
    if let Some(p) = spec.password {
        let _ = writeln!(out, "password: {p}");
        let _ = writeln!(
            out,
            "argon2: m_log2={} t={} p={}",
            COST.m_log2, COST.passes, COST.lanes
        );
        let _ = writeln!(out, "salt-hex: {}", hex(&salt).to_lowercase());
    }
    if let Some(n) = spec.name {
        let _ = writeln!(out, "name: {n}");
    }
    let _ = writeln!(out, "codec: {}", codec.name());
    let _ = writeln!(out, "truncated: {truncated}");
    let _ = writeln!(out, "total-size: {}", spec.original.len());
    let _ = writeln!(
        out,
        "content-hash: {}",
        hex(&meta.content_hash).to_lowercase()
    );
    let _ = writeln!(out, "plaintext-hex: {}", hex(stored).to_lowercase());
    let _ = writeln!(
        out,
        "encode: {}",
        if codec == Codec::None {
            "exact"
        } else {
            "decode-only"
        }
    );
    let _ = writeln!(out, "parts: {}", frames.len());
    for f in &frames {
        let _ = writeln!(out, "qr: {}", f.to_text());
    }
    for f in &frames {
        let _ = writeln!(
            out,
            "qr-bytes-hex: {}",
            hex(&f.to_qr_bytes()).to_lowercase()
        );
    }
    for f in &frames {
        for line in typed::render(f) {
            let _ = writeln!(out, "typed: {line}");
        }
    }
    out
}

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    std::fs::create_dir_all(&dir).expect("vector directory");
    let specs = [
        Spec {
            file: "v1-plain-single.txt",
            description: "suite 0, no compression, one part, with a name",
            password: None,
            salt_start: 0,
            name: Some("hello.txt"),
            original: b"Hello, qeer!\n".to_vec(),
            stored: 13,
            compress: false,
            parts: 1,
        },
        Spec {
            file: "v1-plain-brotli-split.txt",
            description: "suite 0, Brotli, three parts",
            password: None,
            salt_start: 0,
            name: None,
            original: text(4000),
            stored: 4000,
            compress: true,
            parts: 3,
        },
        Spec {
            file: "v1-s1-single.txt",
            description: "suite 1 with low Argon2 cost, no compression, one part",
            password: Some("correct horse battery staple"),
            salt_start: 0x00,
            name: Some("seed.txt"),
            original: b"abandon ability able about above absent\n".to_vec(),
            stored: 40,
            compress: false,
            parts: 1,
        },
        Spec {
            file: "v1-s1-split-truncated.txt",
            description: "suite 1, non-ASCII password (stored in NFC), truncated, three parts",
            password: Some("p\u{e4}ssw\u{f6}rd \u{2713}"),
            salt_start: 0x20,
            name: Some("long.bin"),
            original: (0..1000u32).map(|i| (i * 7 + 3) as u8).collect(),
            stored: 600,
            compress: false,
            parts: 3,
        },
        Spec {
            file: "v1-s1-brotli.txt",
            description: "suite 1, Brotli, two parts",
            password: Some("correct horse battery staple"),
            salt_start: 0x40,
            name: Some("notes.txt"),
            original: text(3000),
            stored: 3000,
            compress: true,
            parts: 2,
        },
    ];
    for spec in &specs {
        let body = generate(spec);
        std::fs::write(dir.join(spec.file), body).expect("write vector");
        println!("wrote {}", spec.file);
    }
}
