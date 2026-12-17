use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_qeer");

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let path = std::env::temp_dir().join(format!("qeer-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn qeer(dir: &Path, args: &[&str], password: &str) -> Output {
    Command::new(BIN)
        .current_dir(dir)
        .args(args)
        .env("QEER_TEST_PW", password)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E3779B97F4A7C15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 40) as u8
        })
        .collect()
}

const PW: &[&str] = &["--password-env", "QEER_TEST_PW", "--cost", "low"];
const OPEN_PW: &[&str] = &["--password-env", "QEER_TEST_PW"];

fn args<'a>(base: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
    base.iter().chain(extra).copied().collect()
}

#[test]
fn seal_and_open_round_trip() {
    let d = Dir::new("round");
    std::fs::write(d.path("secret.txt"), "attack at dawn\n").unwrap();
    let out = qeer(&d.0, &args(&["secret.txt"], PW), "hunter2hunter2");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(d.path("secret.txt.qeer.png").exists());
    let out = qeer(
        &d.0,
        &args(&["secret.txt.qeer.png"], OPEN_PW),
        "hunter2hunter2",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"attack at dawn\n");
    let out = qeer(
        &d.0,
        &args(&["open", "secret.txt.qeer.png"], OPEN_PW),
        "wrong",
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn split_missing_and_grid() {
    let d = Dir::new("split");
    let data = noise(6000);
    std::fs::write(d.path("data.bin"), &data).unwrap();
    let out = qeer(
        &d.0,
        &args(&["seal", "data.bin", "--max-version", "30"], PW),
        "pw-pw-pw-pw-pw",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut parts: Vec<String> = std::fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("-of-"))
        .collect();
    parts.sort();
    assert!(parts.len() > 1);
    let mut open = vec!["open", "-o", "back.bin"];
    open.extend(parts.iter().rev().map(|s| s.as_str()));
    open.extend(OPEN_PW);
    let out = qeer(&d.0, &open, "pw-pw-pw-pw-pw");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(d.path("back.bin")).unwrap(), data);
    let mut missing = vec!["open", "-o", "x.bin"];
    missing.extend(parts.iter().skip(1).map(|s| s.as_str()));
    missing.extend(OPEN_PW);
    assert_eq!(
        qeer(&d.0, &missing, "pw-pw-pw-pw-pw").status.code(),
        Some(4)
    );

    let out = qeer(
        &d.0,
        &args(
            &[
                "seal",
                "data.bin",
                "--layout",
                "grid",
                "-o",
                "grid.png",
                "--max-version",
                "30",
            ],
            PW,
        ),
        "pw-pw-pw-pw-pw",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = qeer(
        &d.0,
        &args(&["open", "grid.png", "-o", "grid.bin"], OPEN_PW),
        "pw-pw-pw-pw-pw",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(d.path("grid.bin")).unwrap(), data);
}

#[test]
fn text_forms_and_paper() {
    let d = Dir::new("text");
    let out = qeer(
        &d.0,
        &args(&["seal", "--text", "hello there", "--print"], PW),
        "pw-pw-pw-pw-pw",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.starts_with("QEER:"));
    let out = qeer(
        &d.0,
        &args(&["open", "--text", printed.trim_end_matches('\n')], OPEN_PW),
        "pw-pw-pw-pw-pw",
    );
    assert_eq!(out.stdout, b"hello there");

    std::fs::write(d.path("note.txt"), noise(3000)).unwrap();
    let out = qeer(
        &d.0,
        &args(&["seal", "note.txt", "--paper", "--label", "test"], PW),
        "pw-pw-pw-pw-pw",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pdf = std::fs::read(d.path("note.txt.qeer.pdf")).unwrap();
    assert!(pdf.starts_with(b"%PDF-1.4"));

    let out = qeer(
        &d.0,
        &args(&["seal", "note.txt", "-o", "note.txt"], PW),
        "pw-pw-pw-pw-pw",
    );
    assert!(!out.status.success());
}

#[test]
fn plain_mode_and_inspect() {
    let d = Dir::new("plain");
    std::fs::write(d.path("p.txt"), "not secret").unwrap();
    let out = qeer(&d.0, &["seal", "p.txt", "--no-encrypt", "-o", "p.svg"], "");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = qeer(&d.0, &["seal", "p.txt", "--no-encrypt", "-o", "p.png"], "");
    assert!(out.status.success());
    let out = qeer(&d.0, &["inspect", "p.png"], "");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("suite: plain") && text.contains("name: p.txt"),
        "{text}"
    );
    let out = qeer(&d.0, &["p.png"], "");
    assert_eq!(out.stdout, b"not secret");
}

#[test]
fn gen_pass_and_spec() {
    let d = Dir::new("misc");
    let out = qeer(&d.0, &["gen-pass", "-n", "2"], "");
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_ne!(lines[0], lines[1]);
    assert_eq!(lines[0].replace('-', "").len(), 26);
    let out = qeer(&d.0, &["spec"], "");
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("Suite registry")
    );
}
