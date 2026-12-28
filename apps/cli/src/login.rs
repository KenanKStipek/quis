//! `quis login` — read the API key from a no-echo prompt or from stdin and
//! store it. The key is never echoed, printed or accepted as a flag
//! (argv shows up in `ps` and shell history).

use std::io::{self, BufRead, IsTerminal, Read, Write};

use crate::config;
use crate::exit::CliError;

/// Read one line from `input`, trimmed. Used for the piped-stdin path.
pub fn read_key_from(input: &mut dyn BufRead) -> Result<String, CliError> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|_| CliError::Usage("can't read the API key from standard input".into()))?;
    let key = line.trim().to_string();
    if key.is_empty() {
        return Err(CliError::Usage("no API key given".into()));
    }
    check_key(&key)?;
    Ok(key)
}

/// A key holds no control characters. Pasted text can carry escape sequences
/// (an arrow key, a bracketed paste) that would otherwise be stored as the key.
fn check_key(key: &str) -> Result<(), CliError> {
    if key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(CliError::Usage(
            "the API key contains a control character; nothing was stored".into(),
        ));
    }
    Ok(())
}

/// Prompt on a terminal (no echo) or read a line from piped stdin.
pub fn read_key() -> Result<String, CliError> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let key = read_hidden_line(&stdin, "API key (it isn't shown): ");
        eprintln!();
        let key = key?;
        let key = key.trim().to_string();
        if key.is_empty() {
            return Err(CliError::Usage("no API key given".into()));
        }
        check_key(&key)?;
        Ok(key)
    } else {
        read_key_from(&mut stdin.lock())
    }
}

/// Reads a line with terminal echo disabled; echo is restored even on error.
#[cfg(unix)]
fn read_hidden_line(stdin: &io::Stdin, prompt: &str) -> Result<String, CliError> {
    use std::os::fd::AsRawFd;

    struct EchoGuard {
        fd: i32,
        saved: libc::termios,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: restoring the attributes captured from this same fd.
            // TCSANOW, not TCSAFLUSH: flushing would drop anything typed ahead.
            unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved) };
        }
    }

    let fd = stdin.as_raw_fd();
    // SAFETY: `termios` is plain data; tcgetattr fills it for a valid tty fd.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut term) } != 0 {
        return Err(CliError::Usage(
            "could not read the terminal settings".into(),
        ));
    }
    let _guard = EchoGuard { fd, saved: term };
    // No echo, no line editing, no signals: bytes are read one at a time so Ctrl-C
    // cancels at once and the terminal is restored (a signal would end the
    // process with echo still off). TCSANOW keeps a key that was typed or pasted
    // ahead of the prompt.
    term.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ISIG | libc::ICANON);
    term.c_cc[libc::VMIN] = 1;
    term.c_cc[libc::VTIME] = 0;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) } != 0 {
        return Err(CliError::Usage("could not turn off terminal echo".into()));
    }
    // The prompt appears only once echo is off, so anything typed after seeing it
    // is never shown.
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut stdin = stdin.lock();
    let mut line: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stdin.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(CliError::Usage("could not read the API key".into())),
        }
        match byte[0] {
            b'\n' | b'\r' => break,
            0x03 => return Err(CliError::Usage("cancelled".into())),
            // Ctrl-D ends input only on an empty line, as in a cooked terminal.
            0x04 if line.is_empty() => break,
            0x04 => {}
            // Ctrl-U clears the line, as in a cooked terminal.
            0x15 => line.clear(),
            0x08 | 0x7f => {
                // Drop one whole UTF-8 character.
                while let Some(b) = line.pop() {
                    if b & 0xC0 != 0x80 {
                        break;
                    }
                }
            }
            // Any other control byte (Esc from an arrow key, Tab, …) is not part
            // of a key; stop rather than store something the user did not mean.
            b if b < 0x20 => {
                return Err(CliError::Usage(
                    "the API key contains a control character; nothing was stored".into(),
                ))
            }
            b => line.push(b),
        }
    }
    String::from_utf8(line).map_err(|_| CliError::Usage("the API key is not valid UTF-8".into()))
}

#[cfg(not(unix))]
fn read_hidden_line(_stdin: &io::Stdin, _prompt: &str) -> Result<String, CliError> {
    Err(CliError::Usage(
        "a key can't be typed here: give it on standard input".into(),
    ))
}

/// Run `quis login`: returns the path the key was stored in.
pub fn run(
    env: &dyn Fn(&str) -> Option<String>,
    api_url: Option<&str>,
) -> Result<std::path::PathBuf, CliError> {
    if let Some(url) = api_url {
        config::validate_url(url)?;
        if let Some(w) = config::plain_http_warning(url) {
            crate::app::warn(&w);
        }
    }
    let path = config::credentials_path(env)?;
    let key = read_key()?;
    config::save_login(&path, &key, api_url)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_trims_one_line() {
        let mut input = io::Cursor::new(b"  sk-test-CANARY-1 \nsecond line\n".to_vec());
        assert_eq!(read_key_from(&mut input).unwrap(), "sk-test-CANARY-1");
    }

    #[test]
    fn empty_input_is_an_error() {
        let mut input = io::Cursor::new(b"\n".to_vec());
        assert!(read_key_from(&mut input).is_err());
        let mut input = io::Cursor::new(Vec::new());
        assert!(read_key_from(&mut input).is_err());
    }

    #[test]
    fn control_characters_are_refused() {
        for bad in ["sk-test\u{1b}[A-1\n", "sk\ttest\n", "sk-test-\u{7f}1\n"] {
            let mut input = io::Cursor::new(bad.as_bytes().to_vec());
            let err = read_key_from(&mut input).unwrap_err();
            assert_eq!(err.code(), crate::exit::USAGE, "{bad:?}");
            assert!(!err.message().contains("sk-test"));
        }
    }
}
