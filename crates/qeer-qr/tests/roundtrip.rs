use qeer_core::frame::{self, Frame};
use qeer_qr::render::{self, Rgb, Style};
use qeer_qr::{Ecc, Mode, build, frame_capacity, scan};

fn message(n: usize) -> Vec<u8> {
    let mut x = 0x2545F4914F6CDD1Du64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

fn style(scale: u32) -> Style {
    Style {
        scale,
        margin: 4,
        fg: Rgb::BLACK,
        bg: Rgb::WHITE,
    }
}

fn frames_of(contents: Vec<Vec<u8>>) -> Vec<Frame> {
    contents
        .iter()
        .map(|c| frame::from_qr_content(c).unwrap())
        .collect()
}

#[test]
fn max_size_text_code_scans() {
    let cap = frame_capacity(Ecc::M, 40, Mode::Text);
    let msg = message(cap - frame::OVERHEAD);
    let frames = frame::split(&msg, 1);
    assert_eq!(frames[0].to_bytes().len(), cap);
    let codes = build(&frames, Mode::Text, Ecc::M, 40).unwrap();
    assert_eq!(codes[0].version, 40);
    let png = render::png(&[&codes[0]], &style(4));
    let found = frames_of(scan::decode_image(&png).unwrap());
    assert_eq!(found, frames);
}

#[test]
fn bytes_mode_scans() {
    let msg = message(900);
    let frames = frame::split(&msg, 1);
    let codes = build(&frames, Mode::Bytes, Ecc::Q, 40).unwrap();
    let png = render::png(&[&codes[0]], &style(5));
    assert_eq!(frames_of(scan::decode_image(&png).unwrap()), frames);
}

#[test]
fn grid_scans_all_parts() {
    let msg = message(3000);
    let frames = frame::split(&msg, 5);
    let codes = build(&frames, Mode::Text, Ecc::M, 40).unwrap();
    let refs: Vec<_> = codes.iter().collect();
    let png = render::png(&refs, &style(4));
    let mut found = frames_of(scan::decode_image(&png).unwrap());
    found.sort_by_key(|f| f.index);
    assert_eq!(found, frames);
    assert_eq!(frame::join(&found).unwrap(), msg);
}
