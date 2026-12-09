//! Windows only: the named pipe the native messaging host connects to (one connection per open
//! extension popup). Messages are a 32-bit little-endian length plus JSON, like native messaging
//! itself; `browser.rs` decides the answers.
//!
//! Who can connect: only programs running as the same Windows user on this PC. The pipe gets an
//! access list naming just the current user (Windows' default would let every user read it),
//! remote clients are refused, and DLOCK must be the pipe's first owner, so another program can't
//! pretend to be DLOCK by creating the pipe before it.

use std::io;

use tauri::{AppHandle, Manager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{HSTRING, PWSTR};

use crate::browser::{Browsers, Connection};
use crate::shared::SESSION;

/// Largest message accepted (the host enforces the same limit).
const MAX_MESSAGE: usize = 1024 * 1024;

/// Starts serving the pipe in the background. If it can't be opened (e.g. a second DLOCK is
/// running), the reason is shown in Settings → Browsers.
pub fn start(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        if let Err(err) = serve(&app).await {
            app.state::<Browsers>().set_problem(format!("Browsers can't connect to DLOCK: {err}"));
        }
    });
}

/// The pipe's name; the host uses the same one (see `native-host/src/main.rs`).
fn pipe_name() -> io::Result<String> {
    let user = std::env::var("USERNAME").map_err(|_| io::Error::new(io::ErrorKind::NotFound, "no USERNAME"))?;
    Ok(format!(r"\\.\pipe\io.github.daebug.dlock.{user}"))
}

async fn serve(app: &AppHandle) -> io::Result<()> {
    let name = pipe_name()?;
    let access = CurrentUserOnly::new()?;
    let mut server = create(&name, &access, true)?;
    loop {
        // Fails e.g. when the host gave up before DLOCK answered; only that connection is lost.
        let connected = server.connect().await;
        // A new instance waits for the next popup while this one is being served.
        let client = std::mem::replace(&mut server, create(&name, &access, false)?);
        if connected.is_ok() {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                // A broken connection only ends that popup's session.
                let _ = serve_client(client, app).await;
            });
        }
    }
}

fn create(name: &str, access: &CurrentUserOnly, first: bool) -> io::Result<NamedPipeServer> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: access.0.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES whose descriptor lives as long as
    // `access`; Windows copies it while creating the pipe.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
    }
}

/// Answers one popup's messages, one at a time, until the host closes the pipe.
async fn serve_client(mut pipe: NamedPipeServer, app: AppHandle) -> io::Result<()> {
    let mut connection = Connection::default();
    while let Some(request) = read_message(&mut pipe).await? {
        let app = app.clone();
        // Vault work can wait for an unlock in progress (Argon2), so it runs off the async threads.
        let (answer, next) = tauri::async_runtime::spawn_blocking(move || {
            let answer = app.state::<Browsers>().handle(&SESSION, &app, &mut connection, &request);
            (answer, connection)
        })
        .await
        .map_err(io::Error::other)?;
        connection = next;
        write_message(&mut pipe, answer.to_string().as_bytes()).await?;
    }
    Ok(())
}

async fn read_message(pipe: &mut NamedPipeServer) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    match pipe.read_exact(&mut length).await {
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    };
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut message = vec![0; length];
    pipe.read_exact(&mut message).await?;
    Ok(Some(message))
}

async fn write_message(pipe: &mut NamedPipeServer, message: &[u8]) -> io::Result<()> {
    let length = u32::try_from(message.len())
        .ok()
        .filter(|&length| length as usize <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "answer too large"))?;
    pipe.write_all(&length.to_le_bytes()).await?;
    pipe.write_all(message).await?;
    pipe.flush().await
}

/// A security descriptor allowing only the current Windows user (built once, freed on drop).
struct CurrentUserOnly(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is created once, never changed, and only read by Windows when a pipe
// instance is created.
unsafe impl Send for CurrentUserOnly {}
unsafe impl Sync for CurrentUserOnly {}

impl CurrentUserOnly {
    fn new() -> io::Result<Self> {
        // "O:<SID>" = owned by that user (the native host checks it, so another account's pipe with
        // the same name is refused; without it an elevated DLOCK's pipe would be owned by the
        // Administrators group); "D:P" = protected access list; "A;;GA;;;<SID>" = full access for
        // that user only.
        let sid = current_user_sid()?;
        let sddl = HSTRING::from(format!("O:{sid}D:P(A;;GA;;;{sid})"));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is a valid wide string; Windows allocates `descriptor`, freed in `drop`.
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, SDDL_REVISION_1, &mut descriptor, None) }?;
        Ok(Self(descriptor))
    }
}

impl Drop for CurrentUserOnly {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// The current user's security identifier as text (e.g. `S-1-5-21-…`).
fn current_user_sid() -> io::Result<String> {
    // SAFETY: standard token query; the buffer is sized by the first call and aligned for
    // TOKEN_USER (u64 elements); the token handle and the SID text are released before returning.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let mut size = 0;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut size);
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let result = GetTokenInformation(token, TokenUser, Some(buffer.as_mut_ptr().cast()), size, &mut size);
        let _ = CloseHandle(token);
        result?;
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut text)?;
        let sid = text.to_string().map_err(io::Error::other);
        LocalFree(Some(HLOCAL(text.0.cast())));
        sid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_user_has_a_sid_and_an_access_list() {
        assert!(current_user_sid().unwrap().starts_with("S-1-5-"));
        CurrentUserOnly::new().unwrap();
    }
}
