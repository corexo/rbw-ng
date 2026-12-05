//! What rbw needs from Windows: the pipe between rbw and rbw-agent, which
//! only this user's processes may use, and a few facts about processes.

use std::os::windows::io::{
    AsRawHandle as _, FromRawHandle as _, OwnedHandle,
};

use windows_sys::Win32::{
    Foundation::{
        LocalFree, SetHandleInformation, ERROR_PIPE_BUSY, HANDLE,
        HANDLE_FLAG_INHERIT,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken,
            QueryFullProcessImageNameW, WaitForSingleObject, INFINITE,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

// Not in the Threading module of windows-sys.
const SYNCHRONIZE: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

/// The Unix file modes rbw sets, which Windows has no use for: the profile's
/// folders are under the user's own, whose access list already keeps other
/// users out, and files made there inherit it.
pub trait Mode {
    #[must_use]
    fn mode(&mut self, mode: u32) -> &mut Self;
}

impl Mode for std::fs::OpenOptions {
    fn mode(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

impl Mode for std::fs::DirBuilder {
    fn mode(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

impl Mode for tokio::fs::OpenOptions {
    fn mode(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn owned(handle: HANDLE) -> OwnedHandle {
    // safety: the caller just got this handle from Windows and owns it
    unsafe { OwnedHandle::from_raw_handle(handle) }
}

// Text that Windows allocated, which LocalFree frees.
fn take_wide(text: *mut u16) -> String {
    // safety: Windows returned a NUL-terminated string
    let mut len = 0;
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    let string = String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(text, len)
    });
    unsafe { LocalFree(text.cast()) };
    string
}

// The user a process runs as, as a SID such as S-1-5-21-...-1001.
fn user_of(process: HANDLE) -> std::io::Result<String> {
    let mut token = std::ptr::null_mut();
    // safety: token is a valid place for the handle
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0
    {
        return Err(last_error());
    }
    let token = owned(token);
    // a TOKEN_USER and the SID it points to; u64 for the alignment
    let mut buffer = [0u64; 32];
    let mut len = 0;
    // safety: the buffer is as long as its length says
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            u32::try_from(std::mem::size_of_val(&buffer)).unwrap(),
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    // safety: GetTokenInformation wrote a TOKEN_USER
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut text = std::ptr::null_mut();
    // safety: the SID is valid while the buffer lives
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &raw mut text) } == 0 {
        return Err(last_error());
    }
    Ok(take_wide(text))
}

/// The SID of the user this process runs as.
pub fn user() -> std::io::Result<String> {
    // safety: the pseudo handle of this process is always valid
    user_of(unsafe { GetCurrentProcess() })
}

fn open_process(pid: u32, access: u32) -> std::io::Result<OwnedHandle> {
    // safety: plain call
    let process = unsafe { OpenProcess(access, 0, pid) };
    if process.is_null() {
        return Err(last_error());
    }
    Ok(owned(process))
}

/// Access to a pipe for this user alone: not for other users, and not from
/// the network.
pub struct OwnerOnly {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

impl OwnerOnly {
    pub fn new() -> std::io::Result<Self> {
        // a protected access list with one entry: everything, for this user
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{})", user()?)
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor = std::ptr::null_mut();
        // safety: sddl is NUL-terminated, descriptor a valid place
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(Self {
            descriptor,
            attributes: SECURITY_ATTRIBUTES {
                nLength: u32::try_from(std::mem::size_of::<
                    SECURITY_ATTRIBUTES,
                >())
                .unwrap(),
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
        })
    }

    /// For `ServerOptions::create_with_security_attributes_raw`. Valid as
    /// long as self.
    pub fn as_ptr(&mut self) -> *mut std::ffi::c_void {
        (&raw mut self.attributes).cast()
    }
}

impl Drop for OwnerOnly {
    fn drop(&mut self) {
        // safety: Windows allocated the descriptor in new
        unsafe { LocalFree(self.descriptor) };
    }
}

// safety: the descriptor is plain memory that nothing else points to
unsafe impl Send for OwnerOnly {}

/// Connects to an agent's pipe. Fails unless the process that serves it
/// runs as this user: pipe names are shared by every user of the computer,
/// and requests carry the master password.
pub fn connect(pipe: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(2);
    let file = loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            // the server may learn who connects, not act as them
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe)
        {
            // the agent is between two clients
            Err(e)
                if e.raw_os_error()
                    == Some(ERROR_PIPE_BUSY.cast_signed())
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            other => break other?,
        }
    };
    let mut server = 0;
    // safety: the handle is an open pipe, server a valid place
    if unsafe {
        GetNamedPipeServerProcessId(file.as_raw_handle(), &raw mut server)
    } == 0
    {
        return Err(last_error());
    }
    let served_by = open_process(server, PROCESS_QUERY_LIMITED_INFORMATION)
        .and_then(|process| user_of(process.as_raw_handle()));
    if served_by.ok() != Some(user()?) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the agent's pipe is served by another user",
        ));
    }
    Ok(file)
}

/// The process on the other end of a pipe that this process serves.
pub fn pipe_client(
    pipe: &impl std::os::windows::io::AsRawHandle,
) -> Option<u32> {
    let mut pid = 0;
    // safety: pid is a valid place; a wrong handle only fails the call
    (unsafe {
        GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid)
    } != 0)
        .then_some(pid)
}

/// The name of a running process's program, without folder or ".exe".
pub fn process_name(pid: u32) -> Option<String> {
    let process =
        open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    let mut path = [0u16; 1024];
    let mut len = u32::try_from(path.len()).unwrap();
    // safety: the buffer is as long as len says
    let ok = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            0,
            path.as_mut_ptr(),
            &raw mut len,
        )
    };
    if ok == 0 {
        return None;
    }
    let path =
        String::from_utf16_lossy(path.get(..usize::try_from(len).ok()?)?);
    std::path::Path::new(&path)
        .file_stem()
        .map(|name| name.to_string_lossy().into_owned())
}

/// Waits until the process has exited. Returns at once for one that is
/// gone, or that this user may not wait for.
pub fn wait_for_exit(pid: u32) {
    if let Ok(process) = open_process(pid, SYNCHRONIZE) {
        // safety: the handle is open
        unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) };
    }
}

/// Keeps the programs this process starts from inheriting anything it has
/// open, but for what it gives them as their input and output.
///
/// The agent calls it before it starts its daemon: a program that waits for the end
/// of rbw's output, or of its own that rbw inherited, would otherwise wait
/// for the daemon, which never exits.
pub fn keep_handles_private() {
    // Windows numbers handles in fours from the lowest free one, and the
    // agent has opened few by then; a number that is no handle only fails
    for handle in (4..=0x1_0000).step_by(4) {
        // safety: the call changes nothing but a flag of a valid handle
        unsafe {
            SetHandleInformation(
                std::ptr::without_provenance_mut(handle),
                HANDLE_FLAG_INHERIT,
                0,
            );
        }
    }
}
