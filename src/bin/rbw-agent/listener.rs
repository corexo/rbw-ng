// What the agent listens on: a Unix socket, or on Windows a named pipe
// that only this user's programs can open.

#[cfg(unix)]
pub type Stream = tokio::net::UnixStream;
#[cfg(windows)]
pub type Stream = tokio::net::windows::named_pipe::NamedPipeServer;

#[cfg(unix)]
pub struct Listener(tokio::net::UnixListener);

#[cfg(unix)]
impl Listener {
    pub fn bind(path: &std::path::Path) -> std::io::Result<Self> {
        tokio::net::UnixListener::bind(path).map(Self)
    }

    pub fn from_std(
        listener: std::os::unix::net::UnixListener,
    ) -> std::io::Result<Self> {
        tokio::net::UnixListener::from_std(listener).map(Self)
    }

    #[allow(clippy::needless_pass_by_ref_mut)] // as on Windows
    pub async fn accept(&mut self) -> std::io::Result<Stream> {
        self.0.accept().await.map(|(stream, _)| stream)
    }
}

// A pipe has one instance per client: the listener keeps one that waits
// for the next client, and makes another when that client comes.
#[cfg(windows)]
pub struct Listener {
    name: std::path::PathBuf,
    access: rbw::windows::OwnerOnly,
    next: Stream,
}

#[cfg(windows)]
impl Listener {
    // Fails if the pipe exists: another agent, or someone else's program,
    // already answers under that name.
    pub fn bind(name: &std::path::Path) -> std::io::Result<Self> {
        let mut access = rbw::windows::OwnerOnly::new()?;
        let next = instance(name, &mut access, true)?;
        Ok(Self {
            name: name.to_path_buf(),
            access,
            next,
        })
    }

    pub async fn accept(&mut self) -> std::io::Result<Stream> {
        let connected = self.next.connect().await;
        let next = instance(&self.name, &mut self.access, false)?;
        let stream = std::mem::replace(&mut self.next, next);
        connected.map(|()| stream)
    }
}

#[cfg(windows)]
fn instance(
    name: &std::path::Path,
    access: &mut rbw::windows::OwnerOnly,
    first: bool,
) -> std::io::Result<Stream> {
    // safety: the attributes live as long as access, past this call
    unsafe {
        tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, access.as_ptr())
    }
}

#[cfg(windows)]
impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_tuple("Listener").field(&self.name).finish()
    }
}

#[cfg(windows)]
#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::ListeningSocket for Listener {
    type Stream = Stream;

    async fn accept(&mut self) -> std::io::Result<Self::Stream> {
        Self::accept(self).await
    }
}
