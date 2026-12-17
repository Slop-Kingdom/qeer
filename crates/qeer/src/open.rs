use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;

use clap::Args;
use qeer_core::message::Message;
use qeer_core::payload::{Contents, clean_name};
use qeer_core::suite::{Limits, SuiteHeader};
use qeer_core::{Error, frame, hex};

use crate::fail::{EXIT_WRONG_PASSWORD, Failure, Outcome, Say, io, thousands};
use crate::input::{self, Collected};
use crate::pass::{self, PasswordArgs};

#[derive(Args, Debug, Clone)]
pub struct OpenArgs {
    #[arg(
        value_name = "INPUT",
        help = "Images or text files holding qeer codes, in any order; - for standard input"
    )]
    pub inputs: Vec<PathBuf>,
    #[arg(
        long = "text",
        value_name = "TEXT",
        help = "A QEER:... text form, e.g. copied from a phone scanner (repeatable)"
    )]
    pub texts: Vec<String>,
    #[command(flatten)]
    pub password: PasswordArgs,
    #[arg(
        short,
        long,
        value_name = "PATH",
        help = "Write the decrypted data to this file"
    )]
    pub output: Option<PathBuf>,
    #[arg(
        short = 'O',
        long,
        conflicts_with = "output",
        help = "Save under the stored file name in the current directory"
    )]
    pub save: bool,
    #[arg(
        long,
        value_name = "MIB",
        default_value_t = 4096,
        help = "Refuse codes that ask for more Argon2 memory than this"
    )]
    pub max_memory: u64,
    #[arg(
        long,
        value_name = "MIB",
        default_value_t = 1024,
        help = "Refuse to decompress more than this"
    )]
    pub max_output: u64,
    #[arg(short, long, help = "Overwrite existing files")]
    pub force: bool,
    #[arg(short, long, help = "Only print warnings and errors")]
    pub quiet: bool,
}

impl Default for OpenArgs {
    fn default() -> Self {
        OpenArgs {
            inputs: Vec::new(),
            texts: Vec::new(),
            password: PasswordArgs::default(),
            output: None,
            save: false,
            max_memory: 4096,
            max_output: 1024,
            force: false,
            quiet: false,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct InspectArgs {
    #[arg(
        value_name = "INPUT",
        help = "Images or text files holding qeer codes; - for standard input"
    )]
    pub inputs: Vec<PathBuf>,
    #[arg(
        long = "text",
        value_name = "TEXT",
        help = "A QEER:... text form (repeatable)"
    )]
    pub texts: Vec<String>,
}

pub fn collect(inputs: &[PathBuf], texts: &[String]) -> Outcome<Collected> {
    let mut c = Collected::default();
    for path in inputs {
        let bytes = input::read_all(path)?;
        let label = if path.as_os_str() == "-" {
            "standard input".to_string()
        } else {
            path.display().to_string()
        };
        c.add_bytes(&label, &bytes)?;
    }
    for (i, t) in texts.iter().enumerate() {
        c.add_bytes(&format!("--text #{}", i + 1), t.as_bytes())?;
    }
    if inputs.is_empty() && texts.is_empty() {
        let interactive = input::stdin_is_terminal();
        if interactive {
            eprintln!(
                "Paste the QEER:... text or typed blocks, then press Ctrl-D (Ctrl-Z Enter on Windows):"
            );
        }
        let mut bytes = Vec::new();
        io::stdin()
            .read_to_end(&mut bytes)
            .map_err(io("cannot read standard input"))?;
        c.add_bytes("standard input", &bytes)?;
    }
    Ok(c)
}

fn assemble(c: &Collected, say: &Say) -> Outcome<Message> {
    for p in &c.problems {
        say.warn(p);
    }
    if c.foreign > 0 {
        say.warn(format!(
            "ignored {} QR code(s) that are not qeer codes",
            c.foreign
        ));
    }
    let bytes = frame::join(&c.frames).map_err(|e| match e {
        Error::NoFrames if !c.problems.is_empty() => {
            Failure::damaged("no readable qeer codes (see the warnings above)")
        }
        other => Failure::from(other),
    })?;
    Ok(Message::parse(bytes)?)
}

fn describe(message: &Message) -> String {
    let id = frame::message_id(message.bytes());
    format!(
        "message {}, {} bytes, {}",
        hex(&id),
        thousands(message.bytes().len() as u64),
        message.suite.describe()
    )
}

fn decrypt(message: &Message, args: &OpenArgs, say: &Say) -> Outcome<Contents> {
    let limits = Limits {
        max_kdf_memory_kib: args.max_memory.saturating_mul(1024),
        max_output: args.max_output.saturating_mul(1 << 20),
        ..Limits::default()
    };
    if !message.needs_password() {
        say.warn("this code is not encrypted");
        return Ok(message.open(None, &limits)?);
    }
    if let Some(secret) = args.password.given()? {
        return Ok(message.open(Some(&secret), &limits)?);
    }
    for attempt in 1..=3 {
        let secret = pass::prompt("Password: ")?;
        match message.open(Some(&secret), &limits) {
            Err(Error::WrongPassword) if attempt < 3 => say.warn("wrong password, try again"),
            other => return Ok(other?),
        }
    }
    Err(Failure {
        code: EXIT_WRONG_PASSWORD,
        message: "wrong password".into(),
    })
}

fn looks_textual(data: &[u8]) -> bool {
    match std::str::from_utf8(data) {
        Ok(s) => !s
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
        Err(_) => false,
    }
}

fn write_new(path: &PathBuf, data: &[u8], force: bool) -> Outcome<()> {
    if path.exists() && !force {
        return Err(Failure::new(format!(
            "refusing to overwrite {} (use --force)",
            path.display()
        )));
    }
    std::fs::write(path, data).map_err(io(format!("cannot write {}", path.display())))
}

pub fn run(args: &OpenArgs) -> Outcome<()> {
    let say = Say { quiet: args.quiet };
    let collected = collect(&args.inputs, &args.texts)?;
    let message = assemble(&collected, &say)?;
    say.info(format!("qeer: {}", describe(&message)));
    let contents = decrypt(&message, args, &say)?;
    let meta = &contents.meta;
    let name = meta.name.clone();
    say.info(format!(
        "      {}{} bytes, {}",
        name.as_ref().map(|n| format!("{n}, ")).unwrap_or_default(),
        thousands(contents.data.len() as u64),
        if contents.truncated {
            "truncated".to_string()
        } else {
            "size and BLAKE3 content hash verified".to_string()
        }
    ));
    if contents.truncated {
        say.warn(format!(
            "this is only the first {} of {} bytes of the original; BLAKE3 of the complete original: {}",
            thousands(contents.data.len() as u64),
            thousands(meta.total_size),
            hex(&meta.content_hash).to_lowercase()
        ));
    }
    let target = if let Some(p) = &args.output {
        Some(p.clone())
    } else if args.save {
        let stored = name.as_deref().and_then(clean_name).unwrap_or_else(|| {
            format!(
                "qeer-{}.bin",
                hex(&frame::message_id(message.bytes())).to_lowercase()
            )
        });
        Some(PathBuf::from(stored))
    } else {
        None
    };
    match target {
        Some(path) => {
            write_new(&path, &contents.data, args.force)?;
            say.info(format!("      wrote {}", path.display()));
        }
        None => {
            let stdout = io::stdout();
            let tty = stdout.is_terminal();
            if tty && !looks_textual(&contents.data) {
                return Err(Failure::new(format!(
                    "the data is binary ({} bytes{}); use -o FILE or -O to save it",
                    thousands(contents.data.len() as u64),
                    name.map(|n| format!(", stored as {n}")).unwrap_or_default()
                )));
            }
            let mut out = stdout.lock();
            out.write_all(&contents.data)
                .map_err(io("cannot write to standard output"))?;
            if tty && !contents.data.ends_with(b"\n") {
                let _ = out.write_all(b"\n");
            }
        }
    }
    Ok(())
}

pub fn inspect(args: &InspectArgs) -> Outcome<()> {
    let say = Say { quiet: false };
    let collected = collect(&args.inputs, &args.texts)?;
    for p in &collected.problems {
        say.warn(p);
    }
    let mut seen: Vec<String> = collected.frames.iter().map(|f| f.label()).collect();
    seen.sort();
    seen.dedup();
    for s in &seen {
        println!("found {s}");
    }
    let bytes = match frame::join(&collected.frames) {
        Ok(b) => b,
        Err(e) => return Err(Failure::from(e)),
    };
    let message = Message::parse(bytes)?;
    println!("{}", describe(&message));
    println!("suite: {}", message.suite.kind().name());
    if let SuiteHeader::S1(h) = &message.suite {
        println!(
            "argon2id: memory 2^{} KiB, passes {}, lanes {}",
            h.cost.m_log2, h.cost.passes, h.cost.lanes
        );
        println!("salt: {}", hex(&h.salt).to_lowercase());
        println!("commitment: {}", hex(&h.commit).to_lowercase());
    } else {
        let contents = message.open(None, &Limits::default())?;
        println!(
            "name: {}",
            contents.meta.name.as_deref().unwrap_or("(none)")
        );
        println!("codec: {}", contents.codec.name());
        println!(
            "size: {} of {} bytes{}",
            thousands(contents.data.len() as u64),
            thousands(contents.meta.total_size),
            if contents.truncated {
                " (truncated)"
            } else {
                ""
            }
        );
        println!(
            "content blake3: {}",
            hex(&contents.meta.content_hash).to_lowercase()
        );
    }
    Ok(())
}
