//! Where the password of an encrypted key file comes from (leaf KEY-2). The sources are tried in
//! a fixed order and the first non-empty answer wins: the `--password` parameter, the environment
//! variable `SHAAR_KEY_PASSWORD`, the `--password-file` file (owner-only, like the key), one line
//! of the standard input when it is not a terminal, and a prompt on the terminal that does not
//! echo. With none of them the answer is `PasswordRequired`; nothing waits in the background.
//! A password in a parameter stays visible in process lists and shell histories: the file, the
//! environment variable and the standard input are the safer forms.

use std::fs::File;
use std::io::{BufRead, IsTerminal, Read};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::identity::store::{self, seal};
use crate::identity::{Identity, IdentityError};

/// The environment variable that holds the password.
pub const PASSWORD_ENV: &str = "SHAAR_KEY_PASSWORD";
/// The environment variable that holds the NEW password of `key password`.
pub const NEW_PASSWORD_ENV: &str = "SHAAR_NEW_KEY_PASSWORD";
/// The most bytes of a password from a file or the standard input, its line end not counted;
/// every NEW password has the same limit.
const MAX_PASSWORD: u64 = seal::MAX_PASSWORD_LEN as u64;
/// The most bytes read for one: the password, CR LF, and one more that shows the excess.
const MAX_PASSWORD_READ: u64 = MAX_PASSWORD + 3;

/// The explicit sources: what the command line gave.
#[derive(Clone, Default)]
pub struct PasswordSources {
    /// The `--password` value; visible in process lists, so the weakest form.
    pub parameter: Option<Zeroizing<String>>,
    /// The `--password-file` path.
    pub file: Option<PathBuf>,
}

impl PasswordSources {
    /// Sources from what the command line gave: a password value and a password file.
    #[must_use]
    pub fn new(parameter: Option<String>, file: Option<PathBuf>) -> Self {
        Self {
            parameter: parameter.map(Zeroizing::new),
            file,
        }
    }
}

impl std::fmt::Debug for PasswordSources {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("PasswordSources")
            .field("parameter", &self.parameter.as_ref().map(|_| "<redacted>"))
            .field("file", &self.file)
            .finish()
    }
}

/// The password to open an encrypted key file with, from the first source that has one;
/// `prompt` is the text shown before the terminal asks.
/// cancel-safe: NO - a blocking read continues after the waiter is dropped.
pub async fn obtain_password(
    sources: PasswordSources,
    prompt: &'static str,
) -> Result<Zeroizing<String>, IdentityError> {
    obtain(sources, PASSWORD_ENV, prompt, false).await
}

/// A NEW password to set: from the same kinds of source, in the same order, with `env` as the
/// environment variable; a terminal asks twice and refuses two different answers.
/// cancel-safe: NO - see [`obtain_password`].
pub async fn obtain_new_password(
    sources: PasswordSources,
    env: &'static str,
    prompt: &'static str,
) -> Result<Zeroizing<String>, IdentityError> {
    obtain(sources, env, prompt, true).await
}

async fn obtain(
    sources: PasswordSources,
    env_name: &'static str,
    prompt: &'static str,
    confirm: bool,
) -> Result<Zeroizing<String>, IdentityError> {
    tokio::task::spawn_blocking(move || {
        resolve_asked(
            &sources,
            env_name,
            &|name| std::env::var(name).ok(),
            &mut || stdin_line(confirm),
            confirm.then_some("Repeat the password: "),
            &mut |repeat| terminal_password(repeat.unwrap_or(prompt)),
        )
    })
    .await
    .map_err(|error| IdentityError::Io(std::io::Error::other(error)))?
}

/// [`resolve`] with a terminal that is asked through `ask`: `None` for the first question, then,
/// when a new password is set, `repeat` for the second one. A new password over the limit is
/// refused whatever its source.
fn resolve_asked(
    sources: &PasswordSources,
    env_name: &str,
    env: &dyn Fn(&str) -> Option<String>,
    stdin: &mut dyn FnMut() -> StdinAnswer,
    repeat: Option<&str>,
    ask: &mut dyn FnMut(Option<&str>) -> Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>, IdentityError> {
    let mut mismatch = false;
    let answer = resolve(sources, env_name, env, stdin, repeat.is_some(), &mut || {
        let first = ask(None)?;
        if let Some(repeat) = repeat
            && *ask(Some(repeat))? != *first
        {
            mismatch = true;
            return None;
        }
        Some(first)
    });
    match answer {
        Err(IdentityError::PasswordRequired) if mismatch => Err(IdentityError::PasswordMismatch),
        Ok(password) if repeat.is_some() => {
            validate_new_password(&password)?;
            Ok(password)
        }
        other => other,
    }
}

/// Rejects representations that are ambiguous or unsafe for newly chosen passwords.
pub(super) fn validate_new_password(password: &str) -> Result<(), IdentityError> {
    if password.starts_with('\u{feff}')
        || password.contains(['\r', '\n'])
        || password.trim() != password
    {
        Err(IdentityError::InvalidNewPassword)
    } else if password.len() > seal::MAX_PASSWORD_LEN {
        Err(IdentityError::PasswordTooLong)
    } else {
        Ok(())
    }
}

/// The message for a key file that did not load: a password problem is named, anything else stays
/// generic so that no file detail reaches the output.
#[must_use]
pub fn key_load_message(error: &IdentityError) -> String {
    match error {
        IdentityError::PasswordRequired
        | IdentityError::WrongPassword
        | IdentityError::PasswordMismatch
        | IdentityError::PasswordTooLong
        | IdentityError::PasswordFileInsecurePermissions
        | IdentityError::PasswordFileInvalidUtf8
        | IdentityError::InvalidNewPassword => {
            format!("could not load configured identity key: {error}")
        }
        _ => "could not load configured identity key".to_owned(),
    }
}

static INSTALLED: std::sync::OnceLock<PasswordSources> = std::sync::OnceLock::new();

/// Installs the password sources that [`load_unlocked_default`] uses for the rest of the process:
/// the binaries do it once, from their command line. A second call changes nothing.
pub fn install_password_sources(sources: PasswordSources) {
    let _ = INSTALLED.set(sources);
}

/// The installed password sources, or none when none were installed.
#[must_use]
pub fn installed_password_sources() -> PasswordSources {
    INSTALLED.get().cloned().unwrap_or_default()
}

/// [`load_unlocked`] with the installed sources, or with none installed, the environment, the
/// standard input and the terminal.
/// cancel-safe: NO - see [`Identity::load_with_password`].
pub async fn load_unlocked_default(
    path: impl Into<PathBuf>,
    prompt: &'static str,
) -> Result<Identity, IdentityError> {
    load_unlocked(path, installed_password_sources(), prompt).await
}

/// Loads the key file at `path`; when it is encrypted, asks for its password from `sources`.
/// cancel-safe: NO — see [`Identity::load_with_password`].
pub async fn load_unlocked(
    path: impl Into<PathBuf>,
    sources: PasswordSources,
    prompt: &'static str,
) -> Result<Identity, IdentityError> {
    let path = path.into();
    match Identity::load(path.clone()).await {
        Err(IdentityError::PasswordRequired) => {
            let password = obtain_password(sources, prompt).await?;
            Identity::load_with_password(path, &password).await
        }
        other => other,
    }
}

/// The ordering of the sources with every outside input passed in, so that it can be tested.
fn resolve(
    sources: &PasswordSources,
    env_name: &str,
    env: &dyn Fn(&str) -> Option<String>,
    stdin: &mut dyn FnMut() -> StdinAnswer,
    new_password: bool,
    terminal: &mut dyn FnMut() -> Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>, IdentityError> {
    if let Some(parameter) = sources.parameter.as_ref().filter(|text| !text.is_empty()) {
        return Ok(parameter.clone());
    }
    if let Some(text) = env(env_name)
        .map(Zeroizing::new)
        .filter(|text| !text.is_empty())
    {
        return Ok(text);
    }
    if let Some(path) = &sources.file {
        let text = read_password_file(path, new_password)?;
        if !text.is_empty() {
            return Ok(text);
        }
    }
    if let Some(text) = stdin()?.filter(|text| !text.is_empty()) {
        return Ok(text);
    }
    terminal()
        .filter(|text| !text.is_empty())
        .ok_or(IdentityError::PasswordRequired)
}

/// The password in a file with the rights of a key file, without its line end.
fn read_password_file(path: &Path, new_password: bool) -> Result<Zeroizing<String>, IdentityError> {
    let file = File::open(path).map_err(IdentityError::from)?;
    match store::check_private_file(&file) {
        Ok(()) => {}
        Err(IdentityError::InsecurePermissions) => {
            return Err(IdentityError::PasswordFileInsecurePermissions);
        }
        Err(error) => return Err(error),
    }
    let mut bytes = password_buffer();
    file.take(MAX_PASSWORD_READ)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityError::InvalidFormat)?;
    check_length(&bytes)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| IdentityError::PasswordFileInvalidUtf8)?;
    let text = Zeroizing::new(text.to_owned());
    Ok(if new_password {
        trim_one_line_end(text)
    } else {
        trim_line_end(text)
    })
}

/// Sized up front, so that reading leaves no unwiped copy behind a reallocation.
fn password_buffer() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_READ as usize))
}

/// Refuses a password that is too long, read with at most [`MAX_PASSWORD_READ`] bytes. Checked
/// on bytes: a cut input may end inside a character.
fn check_length(bytes: &[u8]) -> Result<(), IdentityError> {
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b'\n' | b'\r'))
        .map_or(0, |last| last + 1);
    if end as u64 > MAX_PASSWORD || bytes.len() as u64 >= MAX_PASSWORD_READ {
        return Err(IdentityError::PasswordTooLong);
    }
    Ok(())
}

fn trim_line_end(mut text: Zeroizing<String>) -> Zeroizing<String> {
    while text.ends_with(['\n', '\r']) {
        text.pop();
    }
    text
}

fn trim_one_line_end(mut text: Zeroizing<String>) -> Zeroizing<String> {
    if text.ends_with("\r\n") {
        text.pop();
        text.pop();
    } else if text.ends_with(['\r', '\n']) {
        text.pop();
    }
    text
}

/// What the standard input gave: a line, nothing usable, or a refusal of what it holds.
type StdinAnswer = Result<Option<Zeroizing<String>>, IdentityError>;

/// One line of the standard input, only when it is not a terminal.
fn stdin_line(confirm: bool) -> StdinAnswer {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Ok(None);
    }
    read_password_line(stdin.lock(), confirm)
}

/// The first line of `input`; unreadable or non-UTF-8 input is no answer, a long one is refused.
fn read_password_line(input: impl BufRead, confirm: bool) -> StdinAnswer {
    let mut bytes = password_buffer();
    if input
        .take(MAX_PASSWORD_READ)
        .read_until(b'\n', &mut bytes)
        .is_err()
    {
        return Ok(None);
    }
    check_length(&bytes)?;
    Ok(std::str::from_utf8(&bytes).ok().map(|line| {
        let line = Zeroizing::new(line.to_owned());
        if confirm {
            trim_one_line_end(line)
        } else {
            trim_line_end(line)
        }
    }))
}

/// The password typed on the terminal, which does not echo it; `None` without a terminal.
fn terminal_password(prompt: &str) -> Option<Zeroizing<String>> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    rpassword::prompt_password(prompt).ok().map(Zeroizing::new)
}

#[cfg(test)]
#[path = "tests/password.rs"]
mod tests;
