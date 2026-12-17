use std::collections::BTreeMap;
use std::path::Path;

use qeer_core::codec::Codec;
use qeer_core::message::Message;
use qeer_core::payload::{self, Meta};
use qeer_core::suite::{Argon2Cost, Limits, Protection, Sealer};
use qeer_core::{Error, Frame, frame, message, password, scan_text, typed};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    file: String,
    fields: BTreeMap<String, String>,
    qr: Vec<String>,
    qr_bytes: Vec<Vec<u8>>,
    typed: Vec<String>,
}

fn load() -> Vec<Vector> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(
        files.len() >= 5,
        "expected test vectors in {}",
        dir.display()
    );
    files
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).unwrap();
            let mut v = Vector {
                file: path.file_name().unwrap().to_string_lossy().into_owned(),
                fields: BTreeMap::new(),
                qr: Vec::new(),
                qr_bytes: Vec::new(),
                typed: Vec::new(),
            };
            for line in text.lines() {
                let (key, value) = line.split_once(": ").unwrap();
                match key {
                    "qr" => v.qr.push(value.to_string()),
                    "qr-bytes-hex" => v.qr_bytes.push(unhex(value)),
                    "typed" => v.typed.push(value.to_string()),
                    _ => {
                        v.fields.insert(key.to_string(), value.to_string());
                    }
                }
            }
            v
        })
        .collect()
}

fn sorted(mut frames: Vec<Frame>) -> Vec<Frame> {
    frames.sort_by_key(|f| f.index);
    frames
}

#[test]
fn every_vector_decodes_from_every_form() {
    for v in load() {
        let from_text: Vec<Frame> = v.qr.iter().map(|t| frame::from_text(t).unwrap()).collect();
        let from_bytes: Vec<Frame> = v
            .qr_bytes
            .iter()
            .map(|b| frame::from_qr_content(b).unwrap())
            .collect();
        let typed_input: String = v.typed.iter().map(|l| format!("{l}\n")).collect();
        let from_typed: Vec<Frame> = typed::parse(&typed_input)
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        let from_scan: Vec<Frame> = scan_text(&v.qr.join("\n"))
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(sorted(from_bytes), sorted(from_text.clone()), "{}", v.file);
        assert_eq!(sorted(from_typed), sorted(from_text.clone()), "{}", v.file);
        assert_eq!(sorted(from_scan), sorted(from_text.clone()), "{}", v.file);
        assert_eq!(from_text.len().to_string(), v.fields["parts"], "{}", v.file);

        let mut reversed = from_text.clone();
        reversed.reverse();
        let msg = Message::parse(frame::join(&reversed).unwrap()).unwrap();
        let pw = v.fields.get("password").map(|p| password::normalize(p));
        let contents = msg
            .open(pw.as_deref().map(|p| &p[..]), &Limits::default())
            .unwrap();
        assert_eq!(
            &contents.data[..],
            &unhex(&v.fields["plaintext-hex"])[..],
            "{}",
            v.file
        );
        assert_eq!(
            contents.truncated.to_string(),
            v.fields["truncated"],
            "{}",
            v.file
        );
        assert_eq!(
            contents.meta.total_size.to_string(),
            v.fields["total-size"],
            "{}",
            v.file
        );
        assert_eq!(
            contents.meta.content_hash.to_vec(),
            unhex(&v.fields["content-hash"]),
            "{}",
            v.file
        );
        assert_eq!(
            contents.meta.name.as_deref(),
            v.fields.get("name").map(|s| s.as_str())
        );
        assert_eq!(contents.codec.name(), v.fields["codec"], "{}", v.file);
        if pw.is_some() {
            assert_eq!(
                msg.open(Some(b"not the password"), &Limits::default())
                    .unwrap_err(),
                Error::WrongPassword,
                "{}",
                v.file
            );
        }
    }
}

#[test]
fn exact_vectors_reencode_byte_for_byte() {
    for v in load().into_iter().filter(|v| v.fields["encode"] == "exact") {
        let data = unhex(&v.fields["plaintext-hex"]);
        let meta = Meta {
            total_size: v.fields["total-size"].parse().unwrap(),
            content_hash: unhex(&v.fields["content-hash"]).try_into().unwrap(),
            name: v.fields.get("name").cloned(),
        };
        let truncated = v.fields["truncated"] == "true";
        let payload = payload::encode(Codec::None, truncated, &meta, &data);
        let secret = v.fields.get("password").map(|p| password::normalize(p));
        let protection = match &secret {
            Some(s) => {
                let parts: Vec<u8> = v.fields["argon2"]
                    .split(' ')
                    .map(|kv| kv.split_once('=').unwrap().1.parse().unwrap())
                    .collect();
                Protection::S1 {
                    password: s,
                    cost: Argon2Cost {
                        m_log2: parts[0],
                        passes: parts[1],
                        lanes: parts[2],
                    },
                }
            }
            None => Protection::Plain,
        };
        let salt: [u8; 32] = match v.fields.get("salt-hex") {
            Some(h) => unhex(h).try_into().unwrap(),
            None => [0; 32],
        };
        let sealer = Sealer::with_salt(&protection, salt).unwrap();
        let msg = message::seal(&sealer, &payload);
        let frames = frame::split(&msg, v.qr.len());
        let texts: Vec<String> = frames.iter().map(|f| f.to_text()).collect();
        assert_eq!(texts, v.qr, "{}", v.file);
    }
}
