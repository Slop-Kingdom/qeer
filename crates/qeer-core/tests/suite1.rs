use qeer_core::Error;
use qeer_core::frame;
use qeer_core::message::Message;
use qeer_core::pack::{self, Input, Options, Overflow};
use qeer_core::payload::Meta;
use qeer_core::suite::{Argon2Cost, Limits, Protection, Sealer, SuiteKind};

const FAST: Argon2Cost = Argon2Cost {
    m_log2: 10,
    passes: 1,
    lanes: 1,
};

fn sealed(password: &[u8], data: &[u8]) -> Vec<u8> {
    let input = Input {
        data,
        meta: Meta {
            total_size: data.len() as u64,
            content_hash: *blake3::hash(data).as_bytes(),
            name: None,
        },
    };
    let opts = Options {
        suite: SuiteKind::S1,
        compress: true,
        frame_capacity: 2000,
        max_parts: 4,
        overflow: Overflow::Split,
    };
    let plan = pack::plan(&input, &opts).unwrap();
    let sealer = Sealer::new(&Protection::S1 {
        password,
        cost: FAST,
    })
    .unwrap();
    frame::join(&pack::build(&input, &plan, &sealer)).unwrap()
}

#[test]
fn round_trip() {
    let message = sealed(b"correct horse", b"attack at dawn");
    let parsed = Message::parse(message).unwrap();
    assert!(parsed.needs_password());
    let contents = parsed
        .open(Some(b"correct horse"), &Limits::default())
        .unwrap();
    assert_eq!(&contents.data[..], b"attack at dawn");
}

#[test]
fn wrong_password() {
    let message = sealed(b"correct horse", b"attack at dawn");
    let parsed = Message::parse(message).unwrap();
    assert_eq!(
        parsed
            .open(Some(b"wrong horse"), &Limits::default())
            .unwrap_err(),
        Error::WrongPassword
    );
    assert_eq!(
        parsed.open(None, &Limits::default()).unwrap_err(),
        Error::PasswordRequired
    );
}

#[test]
fn tampered() {
    let mut message = sealed(b"pw", b"attack at dawn");
    let last = message.len() - 20;
    message[last] ^= 0x40;
    let parsed = Message::parse(message).unwrap();
    assert_eq!(
        parsed.open(Some(b"pw"), &Limits::default()).unwrap_err(),
        Error::Tampered
    );
}

#[test]
fn header_is_authenticated() {
    let mut message = sealed(b"pw", b"attack at dawn");
    message[4] = 11;
    let parsed = Message::parse(message).unwrap();
    assert!(parsed.open(Some(b"pw"), &Limits::default()).is_err());
}

#[test]
fn limits_are_enforced() {
    let message = sealed(b"pw", b"x");
    let parsed = Message::parse(message).unwrap();
    let tight = Limits {
        max_kdf_memory_kib: 512,
        ..Limits::default()
    };
    assert!(matches!(
        parsed.open(Some(b"pw"), &tight),
        Err(Error::Limit(_))
    ));
}

#[test]
fn encoding_floor() {
    assert!(FAST.check_for_encoding().is_err());
    assert!(Argon2Cost::DEFAULT.check_for_encoding().is_ok());
}
