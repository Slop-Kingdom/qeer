use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use qeer_core::frame::Frame;
use qeer_core::pack::{self, Input, Options, Overflow};
use qeer_core::suite::{Argon2Cost, Protection, Sealer, SuiteKind};
use qeer_core::{hex, scan_text, typed};
use qeer_qr::paper::{self, PageSize, Sheet};
use qeer_qr::render::{self, Rgb, Style};
use qeer_qr::{Code, Ecc, Mode, scan};

use crate::fail::{Failure, Outcome, Say, io, thousands};
use crate::input::{self, Loaded};
use crate::pass::{self, PasswordArgs};

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CostArg {
    Low,
    Default,
    High,
    Paranoid,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OverflowArg {
    Split,
    Truncate,
    Fail,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum EccArg {
    L,
    M,
    Q,
    H,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum EncodingArg {
    Base45,
    Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum LayoutArg {
    Separate,
    Grid,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PageArg {
    A4,
    Letter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum TermArg {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum TermStyle {
    Ansi,
    Dark,
    Light,
}

#[derive(Args, Debug, Clone)]
pub struct SealArgs {
    #[arg(
        value_name = "INPUT",
        help = "File to encrypt, or - for standard input"
    )]
    pub input: Option<PathBuf>,
    #[arg(
        long,
        value_name = "TEXT",
        conflicts_with_all = ["input", "type_input"],
        help = "Encrypt this text instead of a file (visible in shell history)"
    )]
    pub text: Option<String>,
    #[arg(
        short = 't',
        long = "type",
        id = "type_input",
        conflicts_with = "input",
        help = "Type the data at a hidden prompt"
    )]
    pub type_input: bool,

    #[arg(
        long,
        help_heading = "Encryption",
        help = "Do not encrypt: anyone can read the code (integrity is still checked)"
    )]
    pub no_encrypt: bool,
    #[arg(
        long,
        value_enum,
        default_value_t = CostArg::Default,
        help_heading = "Encryption",
        help = "Argon2 preset: low 256 MiB/3, default 1 GiB/3, high 2 GiB/4, paranoid 4 GiB/6"
    )]
    pub cost: CostArg,
    #[arg(
        long,
        value_name = "MIB",
        help_heading = "Encryption",
        help = "Argon2 memory in MiB, a power of two, at least 64 (overrides the preset)"
    )]
    pub memory: Option<u64>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "Encryption",
        help = "Argon2 passes (overrides the preset)"
    )]
    pub passes: Option<u8>,
    #[arg(
        long,
        value_name = "N",
        help_heading = "Encryption",
        help = "Argon2 lanes (overrides the preset)"
    )]
    pub lanes: Option<u8>,
    #[command(flatten)]
    pub password: PasswordArgs,

    #[arg(
        long,
        help_heading = "Packing",
        help = "Never compress (Brotli is used only when it helps)"
    )]
    pub no_compress: bool,
    #[arg(
        long,
        value_enum,
        default_value_t = OverflowArg::Split,
        help_heading = "Packing",
        help = "When the input does not fit one code: split it, truncate it, or fail"
    )]
    pub overflow: OverflowArg,
    #[arg(
        long,
        value_name = "N",
        default_value_t = 16,
        value_parser = clap::value_parser!(u8).range(1..=255),
        help_heading = "Packing",
        help = "Most QR codes to split into; beyond that the input is truncated"
    )]
    pub max_parts: u8,
    #[arg(
        long,
        value_name = "MIB",
        default_value_t = 64,
        help_heading = "Packing",
        help = "Read at most this much of the input for packing (the whole input is still hashed)"
    )]
    pub max_read: u64,
    #[arg(
        long,
        value_name = "NAME",
        help_heading = "Packing",
        help = "File name to store (default: the input's name)"
    )]
    pub name: Option<String>,
    #[arg(
        long,
        conflicts_with = "name",
        help_heading = "Packing",
        help = "Do not store a file name"
    )]
    pub no_name: bool,

    #[arg(
        long,
        value_enum,
        ignore_case = true,
        default_value_t = EccArg::M,
        help_heading = "QR code",
        help = "Error correction: L 7%, M 15%, Q 25%, H 30% damage tolerated; higher holds less"
    )]
    pub ecc: EccArg,
    #[arg(
        long,
        value_name = "1-40",
        default_value_t = 40,
        value_parser = clap::value_parser!(u8).range(1..=40),
        help_heading = "QR code",
        help = "Largest QR version (size) to use; smaller codes scan more easily"
    )]
    pub max_version: u8,
    #[arg(
        long,
        value_enum,
        default_value_t = EncodingArg::Base45,
        help_heading = "QR code",
        help = "base45: text that phone apps read intact; bytes: about 3% denser"
    )]
    pub encoding: EncodingArg,

    #[arg(
        short,
        long,
        value_name = "PATH",
        help_heading = "Output",
        help = "Output file; the extension picks the format: .png .svg .pdf .txt"
    )]
    pub output: Option<PathBuf>,
    #[arg(
        long,
        value_enum,
        default_value_t = LayoutArg::Separate,
        help_heading = "Output",
        help = "Several codes: one file each, or all in one image"
    )]
    pub layout: LayoutArg,
    #[arg(
        long,
        help_heading = "Output",
        help = "Printable PDF: codes plus a typed backup with per-line checks"
    )]
    pub paper: bool,
    #[arg(long, value_enum, ignore_case = true, default_value_t = PageArg::A4, help_heading = "Output", help = "Paper size for --paper")]
    pub page: PageArg,
    #[arg(
        long,
        value_name = "TEXT",
        help_heading = "Output",
        help = "Title printed on paper and under SVG codes"
    )]
    pub label: Option<String>,
    #[arg(
        long,
        value_enum,
        default_value_t = TermArg::Auto,
        help_heading = "Output",
        help = "Show the code in the terminal (auto: when it fits and there is one code)"
    )]
    pub term: TermArg,
    #[arg(
        long,
        value_enum,
        default_value_t = TermStyle::Ansi,
        help_heading = "Output",
        help = "Terminal drawing: ansi colours, or plain blocks for a dark or light background"
    )]
    pub term_style: TermStyle,
    #[arg(
        long,
        help_heading = "Output",
        help = "Print the text form (QEER:...) to standard output; no image unless -o is given"
    )]
    pub print: bool,
    #[arg(
        short,
        long,
        help_heading = "Output",
        help = "Overwrite existing files"
    )]
    pub force: bool,
    #[arg(
        long,
        help_heading = "Output",
        help = "Show what would be produced, without asking for a password"
    )]
    pub dry_run: bool,
    #[arg(
        long,
        help_heading = "Output",
        help = "Skip decoding the written output back"
    )]
    pub no_verify: bool,
    #[arg(short, long, help = "Only print warnings and errors")]
    pub quiet: bool,

    #[arg(
        long,
        value_name = "PX",
        default_value_t = 8,
        value_parser = clap::value_parser!(u32).range(1..=64),
        help_heading = "Look",
        help = "Pixels per module for PNG and SVG"
    )]
    pub scale: u32,
    #[arg(
        long,
        value_name = "MODULES",
        default_value_t = 4,
        value_parser = clap::value_parser!(u32).range(0..=40),
        help_heading = "Look",
        help = "Quiet zone around each code; scanners want at least 4"
    )]
    pub margin: u32,
    #[arg(
        long,
        value_name = "COLOUR",
        default_value = "black",
        help_heading = "Look",
        help = "Module colour: name, #RGB or #RRGGBB"
    )]
    pub fg: String,
    #[arg(
        long,
        value_name = "COLOUR",
        default_value = "white",
        help_heading = "Look",
        help = "Background colour"
    )]
    pub bg: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Png,
    Svg,
    Pdf,
    Txt,
}

impl Format {
    fn ext(self) -> &'static str {
        match self {
            Format::Png => "png",
            Format::Svg => "svg",
            Format::Pdf => "pdf",
            Format::Txt => "txt",
        }
    }

    fn of(path: &Path) -> Option<Format> {
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "png" => Some(Format::Png),
            "svg" => Some(Format::Svg),
            "pdf" => Some(Format::Pdf),
            "txt" => Some(Format::Txt),
            _ => None,
        }
    }
}

fn ecc(a: EccArg) -> Ecc {
    match a {
        EccArg::L => Ecc::L,
        EccArg::M => Ecc::M,
        EccArg::Q => Ecc::Q,
        EccArg::H => Ecc::H,
    }
}

fn cost(args: &SealArgs) -> Outcome<Argon2Cost> {
    let mut c = match args.cost {
        CostArg::Low => Argon2Cost::LOW,
        CostArg::Default => Argon2Cost::DEFAULT,
        CostArg::High => Argon2Cost::HIGH,
        CostArg::Paranoid => Argon2Cost::PARANOID,
    };
    if let Some(mib) = args.memory {
        if !mib.is_power_of_two() {
            return Err(Failure::new(
                "--memory must be a power of two (64, 128, ... 1024, 2048)",
            ));
        }
        c.m_log2 = (mib.trailing_zeros() + 10) as u8;
    }
    if let Some(p) = args.passes {
        c.passes = p;
    }
    if let Some(l) = args.lanes {
        c.lanes = l;
    }
    c.check_for_encoding()?;
    Ok(c)
}

fn load(args: &SealArgs) -> Outcome<Loaded> {
    let cap = usize::try_from(args.max_read.saturating_mul(1 << 20)).unwrap_or(usize::MAX);
    let stored_name = |default: Option<String>| -> Option<String> {
        if args.no_name {
            None
        } else if let Some(n) = &args.name {
            qeer_core::payload::clean_name(n)
        } else {
            default
        }
    };
    if let Some(text) = &args.text {
        return Ok(input::from_bytes(text.as_bytes(), stored_name(None)));
    }
    if args.type_input {
        let typed = zeroize::Zeroizing::new(
            rpassword::prompt_password("Data (hidden): ")
                .map_err(|e| Failure::new(format!("cannot read from the terminal: {e}")))?,
        );
        return Ok(input::from_bytes(typed.as_bytes(), stored_name(None)));
    }
    match &args.input {
        Some(p) if p.as_os_str() != "-" => {
            let file =
                std::fs::File::open(p).map_err(io(format!("cannot open {}", p.display())))?;
            input::read_stream(file, cap, stored_name(input::file_name(p)))
                .map_err(io(format!("cannot read {}", p.display())))
        }
        _ => {
            if args.input.is_none() && input::stdin_is_terminal() {
                return Err(Failure::new(
                    "nothing to encrypt: give a file, - for standard input, --text or --type",
                ));
            }
            input::read_stream(io::stdin().lock(), cap, stored_name(None))
                .map_err(io("cannot read standard input"))
        }
    }
}

fn with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut s: OsString = base.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

struct Target {
    path: PathBuf,
    codes: Vec<usize>,
}

fn targets(args: &SealArgs, format: Format, parts: usize, msg_id: &[u8; 4]) -> Vec<Target> {
    let all: Vec<usize> = (0..parts).collect();
    let (stem, ext) = match &args.output {
        Some(p) => {
            let ext = p
                .extension()
                .map(|e| e.to_string_lossy().into_owned())
                .unwrap_or_else(|| format.ext().to_string());
            (p.with_extension(""), ext)
        }
        None => {
            let stem = match &args.input {
                Some(p) if p.as_os_str() != "-" => with_suffix(p, ".qeer"),
                _ => PathBuf::from(format!("qeer-{}", hex(msg_id).to_lowercase())),
            };
            (stem, format.ext().to_string())
        }
    };
    let single =
        matches!(format, Format::Pdf | Format::Txt) || parts == 1 || args.layout == LayoutArg::Grid;
    if single {
        vec![Target {
            path: with_suffix(&stem, &format!(".{ext}")),
            codes: all,
        }]
    } else {
        all.into_iter()
            .map(|i| Target {
                path: with_suffix(&stem, &format!(".{}-of-{}.{ext}", i + 1, parts)),
                codes: vec![i],
            })
            .collect()
    }
}

fn refuse_existing(targets: &[Target]) -> Outcome<()> {
    let existing: Vec<String> = targets
        .iter()
        .filter(|t| t.path.exists())
        .map(|t| t.path.display().to_string())
        .collect();
    if existing.is_empty() {
        Ok(())
    } else {
        Err(Failure::new(format!(
            "refusing to overwrite {} (use --force)",
            existing.join(", ")
        )))
    }
}

fn contents_of(frames: &[Frame]) -> BTreeSet<Vec<u8>> {
    frames.iter().map(|f| f.to_bytes()).collect()
}

fn frames_from_contents(contents: &[Vec<u8>]) -> BTreeSet<Vec<u8>> {
    contents
        .iter()
        .filter_map(|c| qeer_core::frame::from_qr_content(c).ok())
        .map(|f| f.to_bytes())
        .collect()
}

pub fn run(args: &SealArgs) -> Outcome<()> {
    let say = Say { quiet: args.quiet };
    let format = if args.paper {
        if let Some(p) = &args.output
            && Format::of(p) != Some(Format::Pdf)
        {
            return Err(Failure::new("--paper writes a PDF; give -o a .pdf name"));
        }
        Format::Pdf
    } else {
        match &args.output {
            Some(p) => Format::of(p).ok_or_else(|| {
                Failure::new(format!(
                    "cannot tell the output format of {}: use .png, .svg, .pdf or .txt",
                    p.display()
                ))
            })?,
            None => Format::Png,
        }
    };
    let style = Style {
        scale: args.scale,
        margin: args.margin,
        fg: Rgb::parse(&args.fg)?,
        bg: Rgb::parse(&args.bg)?,
    };
    if let Some(w) = style.contrast_warning() {
        say.warn(w);
    }
    let suite = if args.no_encrypt {
        SuiteKind::Plain
    } else {
        SuiteKind::S1
    };
    let argon = if args.no_encrypt {
        None
    } else {
        Some(cost(args)?)
    };
    let mode = match args.encoding {
        EncodingArg::Base45 => Mode::Text,
        EncodingArg::Bytes => Mode::Bytes,
    };
    let ecc = ecc(args.ecc);

    let loaded = load(args)?;
    let input = Input {
        data: &loaded.data,
        meta: loaded.meta.clone(),
    };
    let capacity = qeer_qr::frame_capacity(ecc, args.max_version, mode);
    let opts = Options {
        suite,
        compress: !args.no_compress,
        frame_capacity: capacity,
        max_parts: usize::from(args.max_parts),
        overflow: match args.overflow {
            OverflowArg::Split => Overflow::Split,
            OverflowArg::Truncate => Overflow::Truncate,
            OverflowArg::Fail => Overflow::Fail,
        },
    };
    let plan = pack::plan(&input, &opts)?;

    let what = match (&loaded.meta.name, &args.input, &args.text) {
        (Some(n), _, _) => n.clone(),
        (None, _, Some(_)) => "text".into(),
        _ => "input".into(),
    };
    say.info(format!(
        "qeer: {what}, {} bytes → {} QR code{} (ECC {}, {})",
        thousands(loaded.meta.total_size),
        plan.parts,
        if plan.parts == 1 { "" } else { "s" },
        ecc.name(),
        match mode {
            Mode::Text => "Base45",
            Mode::Bytes => "bytes",
        }
    ));
    say.info(match plan.codec {
        qeer_core::codec::Codec::None => format!(
            "      stored {} bytes uncompressed, message {} bytes",
            thousands(plan.stored as u64),
            thousands(plan.message_len as u64)
        ),
        other => format!(
            "      stored {} bytes, {} → {} bytes, message {} bytes",
            thousands(plan.stored as u64),
            other.name(),
            thousands(plan.coded.len() as u64),
            thousands(plan.message_len as u64)
        ),
    });
    if plan.truncated {
        let total = loaded.meta.total_size.max(1);
        say.warn(format!(
            "only the first {} of {} bytes fit ({}%); the rest is NOT stored. Raise --max-parts, lower --ecc or raise --max-version to fit more",
            thousands(plan.stored as u64),
            thousands(loaded.meta.total_size),
            plan.stored as u64 * 100 / total
        ));
    }
    match argon {
        Some(c) => say.info(format!("      {} → XChaCha20-Poly1305", c.describe())),
        None => say.warn("not encrypted: anyone who scans the code can read it"),
    }
    if args.dry_run {
        say.info("      dry run: nothing written");
        return Ok(());
    }

    let write_files = !args.print || args.output.is_some();
    let names_known =
        args.output.is_some() || matches!(&args.input, Some(p) if p.as_os_str() != "-");
    if write_files && names_known && !args.force {
        refuse_existing(&targets(args, format, plan.parts, &[0; 4]))?;
    }

    let secret = match argon {
        Some(_) => Some(pass::for_sealing(&args.password, &say)?),
        None => None,
    };
    let protection = match (&secret, argon) {
        (Some(s), Some(cost)) => Protection::S1 { password: s, cost },
        _ => Protection::Plain,
    };
    if argon.is_some() {
        say.info("      deriving the key…");
    }
    let sealer = Sealer::new(&protection)?;
    let frames = pack::build(&input, &plan, &sealer);
    let msg_id = frames[0].msg_id;
    let codes = qeer_qr::build(&frames, mode, ecc, args.max_version)?;
    say.info(format!(
        "      message {}, QR version {} ({}×{} modules)",
        hex(&msg_id),
        codes[0].version,
        codes[0].width,
        codes[0].width
    ));

    if args.print {
        let mut out = io::stdout().lock();
        for f in &frames {
            writeln!(out, "{}", f.to_text()).map_err(io("cannot write to standard output"))?;
        }
    }
    if write_files {
        let targets = targets(args, format, frames.len(), &msg_id);
        if !args.force {
            refuse_existing(&targets)?;
        }
        for t in &targets {
            let picked: Vec<&Code> = t.codes.iter().map(|&i| &codes[i]).collect();
            let picked_frames: Vec<Frame> = t.codes.iter().map(|&i| frames[i].clone()).collect();
            let bytes = render_target(
                args,
                format,
                &style,
                &picked,
                &picked_frames,
                &frames,
                &plan,
                suite,
                argon,
                &msg_id,
            );
            std::fs::write(&t.path, &bytes)
                .map_err(io(format!("cannot write {}", t.path.display())))?;
            let note = if args.no_verify {
                String::new()
            } else {
                verify(format, &t.path, &picked, &picked_frames, &style)?
            };
            say.info(format!("      wrote {}{note}", t.path.display()));
        }
    }
    show_terminal(args, &codes, &say);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_target(
    args: &SealArgs,
    format: Format,
    style: &Style,
    codes: &[&Code],
    frames: &[Frame],
    all_frames: &[Frame],
    plan: &pack::Plan,
    suite: SuiteKind,
    argon: Option<Argon2Cost>,
    msg_id: &[u8; 4],
) -> Vec<u8> {
    match format {
        Format::Png => render::png(codes, style),
        Format::Svg => {
            let captions: Vec<String> = if codes.len() > 1 || args.label.is_some() {
                frames
                    .iter()
                    .map(|f| {
                        let part = format!("{}/{} {}", f.index, f.count, hex(&f.msg_id));
                        match &args.label {
                            Some(l) => format!("{l} · {part}"),
                            None => part,
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };
            render::svg(codes, style, &captions).into_bytes()
        }
        Format::Txt => all_frames
            .iter()
            .map(|f| f.to_text() + "\n")
            .collect::<String>()
            .into_bytes(),
        Format::Pdf => {
            let protection = match argon {
                Some(c) => format!(
                    "Protection: {} → BLAKE3 subkeys → XChaCha20-Poly1305 (suite 1)",
                    c.describe()
                ),
                None => {
                    "Protection: NONE — not encrypted, anyone who scans this can read it".into()
                }
            };
            let n = all_frames.len();
            let sheet = Sheet {
                title: args.label.clone().unwrap_or_else(|| "qeer backup".into()),
                intro: vec![
                    format!(
                        "Message {} · {} part{} · {} bytes · {} · made with qeer {}",
                        hex(msg_id),
                        n,
                        if n == 1 { "" } else { "s" },
                        thousands(plan.message_len as u64),
                        suite.name(),
                        env!("CARGO_PKG_VERSION")
                    ),
                    protection,
                    "To decode: photograph or scan the codes, then run  qeer open <image>".into(),
                    "No camera? Type the text blocks into a file and run  qeer open <file>. Each line ends in a check".into(),
                    "that catches typos; O/0 and I/L/1 are interchangeable, letter case does not matter.".into(),
                    "Tool and complete format spec: github.com/Slop-Kingdom/qeer (spec/FORMAT.md).".into(),
                ],
                footer: format!("qeer · message {}", hex(msg_id)),
                page: match args.page {
                    PageArg::A4 => PageSize::A4,
                    PageArg::Letter => PageSize::Letter,
                },
                parts: codes
                    .iter()
                    .zip(frames)
                    .map(|(code, f)| paper::Part {
                        code,
                        caption: format!("Part {} of {}", f.index, f.count),
                        typed: typed::render(f),
                    })
                    .collect(),
            };
            paper::pdf(&sheet)
        }
    }
}

fn verify(
    format: Format,
    path: &Path,
    codes: &[&Code],
    frames: &[Frame],
    style: &Style,
) -> Outcome<String> {
    let expected = contents_of(frames);
    let found = match format {
        Format::Png => {
            let bytes =
                std::fs::read(path).map_err(io(format!("cannot read back {}", path.display())))?;
            frames_from_contents(&scan::decode_image(&bytes)?)
        }
        Format::Svg | Format::Pdf => {
            let small = Style {
                scale: 3,
                margin: 4,
                ..*style
            };
            let mut set = BTreeSet::new();
            for code in codes {
                let (w, h, px) = render::luma(&[code], &small);
                set.extend(frames_from_contents(&scan::decode_luma(w, h, &px)));
            }
            if format == Format::Pdf {
                let typed: String = frames
                    .iter()
                    .flat_map(typed::render)
                    .map(|l| l + "\n")
                    .collect();
                let back: BTreeSet<Vec<u8>> = scan_text(&typed)
                    .into_iter()
                    .filter_map(|r| r.ok())
                    .map(|f| f.to_bytes())
                    .collect();
                if back != expected {
                    return Err(Failure::new(
                        "verification failed: the typed backup does not decode",
                    ));
                }
            }
            set
        }
        Format::Txt => {
            let text = std::fs::read_to_string(path)
                .map_err(io(format!("cannot read back {}", path.display())))?;
            scan_text(&text)
                .into_iter()
                .filter_map(|r| r.ok())
                .map(|f| f.to_bytes())
                .collect()
        }
    };
    if found != expected {
        return Err(Failure::new(format!(
            "verification failed: decoded {} of {} codes back from {}; try a larger --scale or a lower --max-version",
            found.intersection(&expected).count(),
            expected.len(),
            path.display()
        )));
    }
    Ok(match format {
        Format::Png | Format::Txt => " (verified by decoding it)".into(),
        Format::Svg => " (QR content verified)".into(),
        Format::Pdf => " (QR content and typed backup verified)".into(),
    })
}

fn show_terminal(args: &SealArgs, codes: &[Code], say: &Say) {
    let stdout_tty = io::stdout().is_terminal();
    let wanted = match args.term {
        TermArg::Never => false,
        TermArg::Always => true,
        TermArg::Auto => stdout_tty && !args.print && codes.len() == 1,
    };
    if !wanted {
        return;
    }
    let margin = 2;
    if args.term == TermArg::Auto {
        let (w, h) = render::terminal_dims(&codes[0], margin);
        match terminal_size::terminal_size() {
            Some((terminal_size::Width(tw), terminal_size::Height(th)))
                if usize::from(tw) >= w && usize::from(th) > h => {}
            _ => {
                say.info(format!(
                    "      (the code needs a {w}×{h} terminal to show here; open the image instead)"
                ));
                return;
            }
        }
    }
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let (color, light) = match args.term_style {
        TermStyle::Ansi if !no_color => (true, false),
        TermStyle::Ansi | TermStyle::Dark => (false, false),
        TermStyle::Light => (false, true),
    };
    let mut out = io::stdout().lock();
    for code in codes {
        let _ = out.write_all(render::terminal(code, margin, color, light).as_bytes());
    }
}
