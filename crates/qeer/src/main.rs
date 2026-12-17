mod fail;
mod input;
mod open;
mod pass;
mod seal;

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand};

use crate::fail::{Failure, Outcome, io};

const SPEC: &str = include_str!("../../../spec/FORMAT.md");

const EXAMPLES: &str = "Examples:
  qeer notes.txt                   encrypt into notes.txt.qeer.png (asks for a password)
  qeer notes.txt.qeer.png          decrypt it again
  qeer seal --paper notes.txt      printable PDF: QR codes plus a typed backup
  qeer seal --layout grid big.txt  several codes in one image
  cat key.pem | qeer - -o key.svg  encrypt standard input to an SVG
  qeer open --text 'QEER:...'      decrypt text copied from a phone scanner
  qeer open part1.png part2.jpg    parts can come in any order
  qeer gen-pass                    make a strong password

Exit codes: 0 ok, 1 error, 2 usage, 3 wrong password, 4 damaged or incomplete codes.";

#[derive(Parser, Debug)]
#[command(
    name = "qeer",
    version,
    about = "Encrypt small files into QR codes and read them back",
    long_about = "Encrypt small files into QR codes and read them back.\n\nGive qeer a file and it encrypts it into a QR code; give it a qeer code (image or text) and it asks for the password and decrypts. Data that does not fit one code is split across several. Encryption: Argon2id → BLAKE3 → XChaCha20-Poly1305. Run `qeer spec` for the full format.",
    args_conflicts_with_subcommands = true,
    after_help = EXAMPLES
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    seal: seal::SealArgs,
}

#[derive(Subcommand, Debug)]
enum Command {
    #[command(about = "Encrypt a file, standard input or text into QR codes")]
    Seal(seal::SealArgs),
    #[command(about = "Decode qeer codes from images or text and decrypt them")]
    Open(open::OpenArgs),
    #[command(about = "Show what qeer codes contain without decrypting")]
    Inspect(open::InspectArgs),
    #[command(name = "gen-pass", about = "Generate a strong random password")]
    GenPass(GenPassArgs),
    #[command(about = "Print the format specification")]
    Spec,
}

#[derive(Args, Debug)]
struct GenPassArgs {
    #[arg(
        long,
        default_value_t = 130,
        value_parser = clap::value_parser!(u32).range(40..=1024),
        help = "Bits of randomness (rounded up to a multiple of 5)"
    )]
    bits: u32,
    #[arg(short = 'n', long, default_value_t = 1, help = "How many passwords")]
    count: u32,
}

fn gen_pass(args: &GenPassArgs) -> Outcome<()> {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let chars = args.bits.div_ceil(5) as usize;
    for _ in 0..args.count {
        let mut raw = zeroize::Zeroizing::new(vec![0u8; chars]);
        getrandom::fill(&mut raw)
            .map_err(|e| Failure::new(format!("random generator failed: {e}")))?;
        let mut out = zeroize::Zeroizing::new(String::with_capacity(chars + chars / 5));
        for (i, b) in raw.iter().enumerate() {
            if i > 0 && i % 5 == 0 {
                out.push('-');
            }
            out.push(char::from(ALPHABET[usize::from(b & 31)]));
        }
        println!("{}", out.as_str());
    }
    eprintln!("{} bits each", chars * 5);
    Ok(())
}

fn sniff_file(path: &Path) -> Outcome<bool> {
    let mut file =
        std::fs::File::open(path).map_err(io(format!("cannot open {}", path.display())))?;
    let mut head = Vec::new();
    file.by_ref()
        .take(input::SNIFF as u64)
        .read_to_end(&mut head)
        .map_err(io(format!("cannot read {}", path.display())))?;
    if qeer_qr::scan::is_image(&head) {
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len > 64 << 20 {
            return Ok(false);
        }
        let all = std::fs::read(path).map_err(io(format!("cannot read {}", path.display())))?;
        return Ok(input::looks_like_qeer(&all));
    }
    Ok(input::looks_like_qeer(&head))
}

fn bare(args: &seal::SealArgs) -> Outcome<()> {
    let nothing = args.input.is_none() && args.text.is_none() && !args.type_input;
    if nothing && input::stdin_is_terminal() {
        Cli::command()
            .print_help()
            .map_err(io("cannot print help"))?;
        return Ok(());
    }
    if let Some(path) = &args.input
        && path.as_os_str() != "-"
        && path.is_file()
        && sniff_file(path)?
    {
        let open_args = open::OpenArgs {
            inputs: vec![path.clone()],
            password: args.password.clone(),
            output: args.output.clone(),
            force: args.force,
            quiet: args.quiet,
            ..open::OpenArgs::default()
        };
        return open::run(&open_args);
    }
    seal::run(args)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match &cli.command {
        None => bare(&cli.seal),
        Some(Command::Seal(a)) => seal::run(a),
        Some(Command::Open(a)) => open::run(a),
        Some(Command::Inspect(a)) => open::inspect(a),
        Some(Command::GenPass(a)) => gen_pass(a),
        Some(Command::Spec) => {
            print!("{SPEC}");
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("qeer: {}", f.message);
            ExitCode::from(f.code)
        }
    }
}
