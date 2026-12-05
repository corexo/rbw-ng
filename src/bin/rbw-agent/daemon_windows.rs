// The Windows side of daemon.rs.

use anyhow::Context as _;

pub struct StartupAck;

impl StartupAck {
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    pub fn ack(self) -> anyhow::Result<()> {
        Ok(())
    }
}

const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// Windows can't fork: the daemon is this program started again, in the
// foreground of no console. The one that started it exits once that
// agent answers, or with its exit code if it fails first.
pub fn daemonize(mode: Mode) -> anyhow::Result<Option<StartupAck>> {
    use std::os::windows::process::CommandExt as _;

    if mode == Mode::Daemon {
        let log = |file| {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(file)
        };
        rbw::windows::keep_handles_private();
        let mut agent = std::process::Command::new(
            std::env::current_exe()
                .context("failed to find the agent's program")?,
        )
        .arg("--no-daemonize")
        .stdin(std::process::Stdio::null())
        .stdout(log(rbw::dirs::agent_stdout_file())?)
        .stderr(log(rbw::dirs::agent_stderr_file())?)
        .creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
        .spawn()
        .context("failed to start the agent")?;
        loop {
            if let Some(status) = agent.try_wait()? {
                std::process::exit(status.code().unwrap_or(1));
            }
            if crate::sock::answers() {
                std::process::exit(0);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    let lock = match rbw::dirs::lock_pid_file() {
        Ok(lock) => lock,
        // the code rbw takes for an agent that already runs
        Err(_) if rbw::dirs::pid_file_is_locked() => std::process::exit(23),
        Err(e) => return Err(e).context("failed to lock pid file"),
    };
    std::fs::write(rbw::dirs::pid_file(), std::process::id().to_string())
        .context("failed to write pid file")?;
    // held until the process exits
    std::mem::forget(lock);
    Ok(None)
}

// How the agent runs: as a daemon that `rbw` starts, in the foreground
// (--no-daemonize), or started by the service manager (--service).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Daemon,
    Foreground,
    Service,
}

impl Mode {
    pub fn from_args() -> Self {
        match std::env::args().nth(1).as_deref() {
            Some("--no-daemonize") => Self::Foreground,
            Some("--service") => Self::Service,
            _ => Self::Daemon,
        }
    }
}
