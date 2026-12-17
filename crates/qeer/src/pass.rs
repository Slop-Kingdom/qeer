use std::path::PathBuf;

use clap::Args;
use qeer_core::password;
use zeroize::Zeroizing;

use crate::fail::{Failure, Outcome, Say, io};

#[derive(Args, Debug, Clone, Default)]
pub struct PasswordArgs {
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "password_env",
        help_heading = "Password",
        help = "Read the password from a file (one trailing newline is ignored)"
    )]
    pub password_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        help_heading = "Password",
        help = "Read the password from an environment variable"
    )]
    pub password_env: Option<String>,
}

pub type Secret = Zeroizing<Vec<u8>>;

impl PasswordArgs {
    pub fn given(&self) -> Outcome<Option<Secret>> {
        if let Some(path) = &self.password_file {
            let bytes = Zeroizing::new(
                std::fs::read(path).map_err(io(format!("cannot read {}", path.display())))?,
            );
            return Ok(Some(password::from_file_bytes(&bytes)?));
        }
        if let Some(var) = &self.password_env {
            let value = Zeroizing::new(std::env::var(var).map_err(|_| {
                Failure::new(format!(
                    "environment variable {var} is not set or not UTF-8"
                ))
            })?);
            return Ok(Some(password::normalize(&value)));
        }
        Ok(None)
    }
}

pub fn prompt(label: &str) -> Outcome<Secret> {
    let typed = Zeroizing::new(rpassword::prompt_password(label).map_err(|e| {
        Failure::new(format!(
            "cannot read a password from the terminal ({e}); use --password-file or --password-env"
        ))
    })?);
    Ok(password::normalize(&typed))
}

pub fn for_sealing(args: &PasswordArgs, say: &Say) -> Outcome<Secret> {
    let secret = match args.given()? {
        Some(s) => s,
        None => {
            let first = prompt("Password: ")?;
            let second = prompt("Repeat password: ")?;
            if *first != *second {
                return Err(Failure::new("the passwords do not match"));
            }
            first
        }
    };
    if secret.is_empty() {
        return Err(Failure::new("the password is empty"));
    }
    let chars = std::str::from_utf8(&secret)
        .map(|s| s.chars().count())
        .unwrap_or(0);
    if chars < 12 {
        say.warn(format!(
            "short password ({chars} characters). Argon2 slows guessing down but cannot save a weak password; `qeer gen-pass` makes a strong one"
        ));
    }
    Ok(secret)
}
