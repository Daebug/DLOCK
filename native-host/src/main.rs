//! DLOCK's native messaging host. Chrome and Brave start this small program when DLOCK's browser
//! extension connects to it, and talk to it through its standard input and output. It passes each
//! message on, unchanged, to the running DLOCK app through a named pipe, and passes DLOCK's answer
//! back. It never sees the vault, keeps nothing and writes nothing to disk; all checks happen in
//! DLOCK. It only checks that the pipe belongs to this Windows user, so another account on the PC
//! can't pose as DLOCK.
//!
//! Message format (both sides): a 32-bit length in the computer's byte order (little-endian on
//! Windows PCs), then that many bytes of UTF-8 JSON. One answer per message, in order.

use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

/// DLOCK's extension (its ID is fixed by the `key` in `extension/manifest.json`).
const ALLOWED_ORIGIN: &str = "chrome-extension://hnmgbkkfgggnognnmjieccofhalohpke/";
/// Largest message passed either way. Chrome accepts at most 1 MB from a host; DLOCK's messages
/// are far smaller.
const MAX_MESSAGE: usize = 1024 * 1024;
/// Sent to the extension when DLOCK isn't running (its pipe doesn't exist).
const NOT_RUNNING: &[u8] = br#"{"error":"notRunning"}"#;
/// Windows' "all pipe instances are busy": DLOCK is just creating the next one.
const ERROR_PIPE_BUSY: i32 = 231;

fn main() -> ExitCode {
    // Chrome passes the calling extension's origin first. The browser already starts this host only
    // for the extension in its manifest; checking again costs nothing.
    if env::args().nth(1).as_deref() != Some(ALLOWED_ORIGIN) {
        return ExitCode::FAILURE;
    }
    let mut browser_in = io::stdin().lock();
    let mut browser_out = io::stdout().lock();
    // Someone else's pipe under DLOCK's name counts as DLOCK not running.
    let mut pipe = match connect() {
        Ok(pipe) if owned_by_me(&pipe).unwrap_or(false) => pipe,
        _ => {
            let _ = write_message(&mut browser_out, NOT_RUNNING);
            return ExitCode::FAILURE;
        }
    };
    match relay(&mut browser_in, &mut browser_out, &mut pipe) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// The pipe's name; DLOCK uses the same one. One per Windows user, so two users signed in on the
/// same PC never reach each other's DLOCK (the pipe is also locked to its owner).
fn pipe_name() -> io::Result<String> {
    let user = env::var("USERNAME").map_err(|_| io::Error::new(ErrorKind::NotFound, "no USERNAME"))?;
    Ok(format!(r"\\.\pipe\io.github.daebug.dlock.{user}"))
}

/// Opens the pipe to DLOCK, waiting briefly if DLOCK is busy setting up the next connection.
fn connect() -> io::Result<File> {
    let name = pipe_name()?;
    let mut tries = 0;
    loop {
        match OpenOptions::new().read(true).write(true).open(&name) {
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                tries += 1;
                thread::sleep(Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

/// Whether the pipe is owned by the Windows user running this host. Pipe names are shared by every
/// account on the PC, so another account could create DLOCK's pipe name first; DLOCK makes its pipe
/// owned by the user it runs as.
#[cfg(windows)]
fn owned_by_me(pipe: &File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows::Win32::Security::{EqualSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_USER};

    let user = current_user()?;
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `pipe` is an open handle (opened with read access, which includes reading its owner);
    // `owner` points into `descriptor`, which Windows allocates and is freed below after the
    // comparison. `user` is a TOKEN_USER buffer from `current_user`, alive for the comparison.
    unsafe {
        let handle = HANDLE(pipe.as_raw_handle());
        GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut descriptor))
            .ok()?;
        let mine = EqualSid(owner, (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid).is_ok();
        LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(mine)
    }
}

/// DLOCK's pipe exists only on Windows.
#[cfg(not(windows))]
fn owned_by_me(_pipe: &File) -> io::Result<bool> {
    Ok(false)
}

/// The current user's TOKEN_USER (their security identifier), in a buffer aligned for it.
#[cfg(windows)]
fn current_user() -> io::Result<Vec<u64>> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: standard token query; the buffer is sized by the first call and aligned for
    // TOKEN_USER (u64 elements); the token handle is closed before returning.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let mut size = 0;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut size);
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let result = GetTokenInformation(token, TokenUser, Some(buffer.as_mut_ptr().cast()), size, &mut size);
        let _ = CloseHandle(token);
        result?;
        Ok(buffer)
    }
}

/// Passes each browser message to DLOCK and DLOCK's answer back, until the browser closes the
/// connection (the extension's popup closed). One message at a time: the pipe is a plain
/// (synchronous) file, which can't read and write at the same moment.
fn relay(browser_in: &mut impl Read, browser_out: &mut impl Write, pipe: &mut (impl Read + Write)) -> io::Result<()> {
    while let Some(request) = read_message(browser_in)? {
        write_message(pipe, &request)?;
        let answer = read_message(pipe)?
            .ok_or_else(|| io::Error::new(ErrorKind::UnexpectedEof, "DLOCK closed the connection"))?;
        write_message(browser_out, &answer)?;
    }
    Ok(())
}

/// One message, or `None` when the other side has closed the connection.
fn read_message(from: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    match from.read_exact(&mut length) {
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_MESSAGE {
        return Err(io::Error::new(ErrorKind::InvalidData, "message too large"));
    }
    let mut message = vec![0; length];
    from.read_exact(&mut message)?;
    Ok(Some(message))
}

fn write_message(to: &mut impl Write, message: &[u8]) -> io::Result<()> {
    if message.len() > MAX_MESSAGE {
        return Err(io::Error::new(ErrorKind::InvalidData, "message too large"));
    }
    to.write_all(&(message.len() as u32).to_ne_bytes())?;
    to.write_all(message)?;
    to.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A stand-in for DLOCK that answers every message with the same message.
    #[derive(Default)]
    struct EchoPipe {
        written: Vec<u8>,
        read: usize,
    }

    impl Write for EchoPipe {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for EchoPipe {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = (&self.written[self.read..]).read(buffer)?;
            self.read += count;
            Ok(count)
        }
    }

    fn frame(message: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        write_message(&mut bytes, message).unwrap();
        bytes
    }

    #[test]
    fn messages_go_to_dlock_and_answers_come_back_in_order() {
        let input = [frame(br#"{"type":"hello"}"#), frame(br#"{"type":"status"}"#)].concat();
        let mut output = Vec::new();
        relay(&mut Cursor::new(&input), &mut output, &mut EchoPipe::default()).unwrap();
        assert_eq!(output, input);
    }

    #[test]
    fn the_length_comes_first_in_little_endian_order() {
        assert_eq!(frame(b"{}"), [2, 0, 0, 0, b'{', b'}']);
    }

    #[test]
    fn a_closed_browser_connection_ends_quietly() {
        let mut output = Vec::new();
        relay(&mut Cursor::new(Vec::new()), &mut output, &mut EchoPipe::default()).unwrap();
        assert!(output.is_empty());
    }

    #[test]
    fn too_large_messages_are_refused() {
        let input = ((MAX_MESSAGE + 1) as u32).to_ne_bytes();
        let mut pipe = EchoPipe::default();
        assert!(relay(&mut Cursor::new(input), &mut Vec::new(), &mut pipe).is_err());
        assert!(pipe.written.is_empty());
    }

    #[test]
    fn dlock_closing_the_pipe_is_an_error() {
        struct ClosedPipe;
        impl Read for ClosedPipe {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for ClosedPipe {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let input = frame(b"{}");
        assert!(relay(&mut Cursor::new(input), &mut Vec::new(), &mut ClosedPipe).is_err());
    }

    /// A pipe made like DLOCK's (owned by this user) passes the owner check. (A pipe owned by
    /// another account can't be made without that account or admin rights.)
    #[cfg(windows)]
    #[test]
    fn a_pipe_made_like_dlocks_belongs_to_this_user() {
        use windows::Win32::Foundation::{CloseHandle, HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_USER};
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE};
        use windows::core::{HSTRING, PWSTR};

        let user = current_user().unwrap();
        let name = format!(r"\\.\pipe\io.github.daebug.dlock.test-{}", std::process::id());
        // SAFETY: test-only Windows calls with valid arguments; everything is freed at the end.
        unsafe {
            let mut text = PWSTR::null();
            ConvertSidToStringSidW((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text).unwrap();
            let sid = text.to_string().unwrap();
            LocalFree(Some(HLOCAL(text.0.cast())));
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            let sddl = HSTRING::from(format!("O:{sid}D:P(A;;GA;;;{sid})"));
            ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, SDDL_REVISION_1, &mut descriptor, None).unwrap();
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: false.into(),
            };
            let server = CreateNamedPipeW(
                &HSTRING::from(name.as_str()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                Some(&attributes),
            );
            assert!(!server.is_invalid());
            let client = OpenOptions::new().read(true).write(true).open(&name).unwrap();
            assert!(owned_by_me(&client).unwrap());
            drop(client);
            let _ = CloseHandle(server);
            LocalFree(Some(HLOCAL(descriptor.0)));
        }
    }
}
