use crate::prelude::*;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

pub fn make_all() -> Result<()> {
    create_dir_all_with_permissions(&cache_dir(), 0o700)?;
    create_dir_all_with_permissions(&runtime_dir(), 0o700)?;
    create_dir_all_with_permissions(&data_dir(), 0o700)?;

    Ok(())
}

// Windows has no modes: the folders inherit the access list of the user's
// own folder, which keeps other users out.
#[cfg(windows)]
fn create_dir_all_with_permissions(
    path: &std::path::Path,
    _mode: u32,
) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|source| Error::CreateDirectory {
        source,
        file: path.to_path_buf(),
    })
}

#[cfg(unix)]
fn create_dir_all_with_permissions(
    path: &std::path::Path,
    mode: u32,
) -> Result<()> {
    // ensure the initial directory creation happens with the correct mode,
    // to avoid race conditions
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .map_err(|source| Error::CreateDirectory {
            source,
            file: path.to_path_buf(),
        })?;
    // but also make sure to forcibly set the mode, in case the directory
    // already existed
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|source| Error::CreateDirectory {
            source,
            file: path.to_path_buf(),
        })?;
    Ok(())
}

pub fn config_file() -> std::path::PathBuf {
    config_dir().join("config.json")
}

const INVALID_PATH: &percent_encoding::AsciiSet =
    &percent_encoding::CONTROLS.add(b'/').add(b'%').add(b':');
#[cfg(windows)]
const INVALID_NAME: &percent_encoding::AsciiSet = &INVALID_PATH
    .add(b'\\')
    .add(b'*')
    .add(b'?')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'|');
pub fn db_file(server: &str, email: &str) -> std::path::PathBuf {
    db_file_in(&cache_dir(), server, email)
}

fn db_file_in(
    cache_dir: &std::path::Path,
    server: &str,
    email: &str,
) -> std::path::PathBuf {
    let server =
        percent_encoding::percent_encode(server.as_bytes(), INVALID_PATH)
            .to_string();
    #[cfg(unix)]
    let name = format!("{server}:{email}.json");
    // Windows file names can't have a colon, nor some of what an email
    // address can
    #[cfg(windows)]
    let name = format!(
        "{server}%3A{}.json",
        percent_encoding::percent_encode(email.as_bytes(), INVALID_NAME)
    );
    cache_dir.join(name)
}

// The db and the agent's socket of a profile that profiles() lists, which
// needn't be the one RBW_PROFILE selects.
pub fn profile_db_file(
    profile: Option<&str>,
    server: &str,
    email: &str,
) -> Result<std::path::PathBuf> {
    let folder = folder_name(profile.map(std::ffi::OsStr::new))?;
    Ok(db_file_in(&cache_dir_of(&folder), server, email))
}

pub fn profile_socket_file(
    profile: Option<&str>,
) -> Result<std::path::PathBuf> {
    let folder = folder_name(profile.map(std::ffi::OsStr::new))?;
    Ok(socket_file_of(&folder))
}

pub fn pid_file() -> std::path::PathBuf {
    runtime_dir().join("pidfile")
}

// On Windows a locked file can't be read by others, so the agent that
// runs holds this one open instead, shared with nobody, and the pid file
// stays readable.
#[cfg(windows)]
pub fn pid_lock_file() -> std::path::PathBuf {
    runtime_dir().join("pidfile.lock")
}

/// Opens the lock file for this process alone. Fails while another has it.
#[cfg(windows)]
pub fn lock_pid_file() -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(pid_lock_file())
}

/// Whether an agent holds the lock file.
#[cfg(windows)]
pub fn pid_file_is_locked() -> bool {
    // ERROR_SHARING_VIOLATION
    lock_pid_file().is_err_and(|e| e.raw_os_error() == Some(32))
}

pub fn agent_stdout_file() -> std::path::PathBuf {
    data_dir().join("agent.out")
}

pub fn agent_stderr_file() -> std::path::PathBuf {
    data_dir().join("agent.err")
}

pub fn device_id_file() -> std::path::PathBuf {
    data_dir().join("device_id")
}

// The vault key, encrypted with a session key that the program that made
// the session keeps (see rbw unlock --session).
pub fn session_file() -> std::path::PathBuf {
    data_dir().join("session.json")
}

pub fn socket_file() -> std::path::PathBuf {
    socket_file_of(&profile())
}

#[cfg(unix)]
fn socket_file_of(folder: &str) -> std::path::PathBuf {
    runtime_dir_of(folder).join("socket")
}

#[cfg(unix)]
pub fn ssh_agent_socket_file() -> std::path::PathBuf {
    runtime_dir().join("ssh-agent-socket")
}

// On Windows the agent listens on named pipes, as the SSH programs there
// expect. Their names are shared by every user of the computer, so the
// user's SID is part of them.
#[cfg(windows)]
fn pipe(folder: &str, name: &str) -> std::path::PathBuf {
    let user = crate::windows::user().unwrap_or_default();
    format!(r"\\.\pipe\{folder}-{user}-{name}").into()
}

#[cfg(windows)]
fn socket_file_of(folder: &str) -> std::path::PathBuf {
    pipe(folder, "socket")
}

#[cfg(windows)]
pub fn ssh_agent_socket_file() -> std::path::PathBuf {
    pipe(&profile(), "ssh-agent-socket")
}

// The SSH socket that launchd holds for the macOS service. launchd creates it
// at login, before anything could create the runtime folder, so it lives in
// a folder that outlasts restarts.
pub fn service_ssh_agent_socket_file() -> std::path::PathBuf {
    data_dir().join("ssh-agent-socket")
}

// Every profile on this computer that has a configuration, with its
// configuration file. The default profile has no name.
pub fn profiles() -> Vec<(Option<String>, std::path::PathBuf)> {
    // Windows gives each profile one folder, with the configuration's
    // folder in it
    let folder = config_dir();
    #[cfg(windows)]
    let folder = folder.parent().map(std::path::Path::to_path_buf);
    #[cfg(unix)]
    let folder = Some(folder);
    let Some(entries) = folder
        .as_deref()
        .and_then(std::path::Path::parent)
        .and_then(|parent| std::fs::read_dir(parent).ok())
    else {
        return vec![];
    };
    let mut profiles: Vec<_> = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            let profile = match name.strip_prefix("rbw-") {
                _ if name == "rbw" => None,
                Some(profile) if !profile.is_empty() => {
                    Some(profile.to_string())
                }
                _ => return None,
            };
            #[cfg(windows)]
            let config = entry.path().join("config").join("config.json");
            #[cfg(unix)]
            let config = entry.path().join("config.json");
            config.is_file().then_some((profile, config))
        })
        .collect();
    profiles.sort();
    profiles
}

// Every folder the profile keeps files in. On macOS the configuration and
// the data share one.
pub fn profile_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = vec![config_dir(), data_dir(), cache_dir(), runtime_dir()];
    // Windows keeps them in two folders that are the profile's alone, the
    // roaming one and the local one
    #[cfg(windows)]
    for dir in &mut dirs {
        if let Some(profile) =
            dir.ancestors().find(|dir| dir.ends_with(profile()))
        {
            *dir = profile.to_path_buf();
        }
    }
    dirs.dedup();
    dirs
}

fn config_dir() -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", &profile()).unwrap();
    project_dirs.config_dir().to_path_buf()
}

fn cache_dir() -> std::path::PathBuf {
    cache_dir_of(&profile())
}

fn cache_dir_of(folder: &str) -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", folder).unwrap();
    project_dirs.cache_dir().to_path_buf()
}

fn data_dir() -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", &profile()).unwrap();
    project_dirs.data_dir().to_path_buf()
}

fn runtime_dir() -> std::path::PathBuf {
    runtime_dir_of(&profile())
}

fn runtime_dir_of(folder: &str) -> std::path::PathBuf {
    let project_dirs =
        directories::ProjectDirs::from("", "", folder).unwrap();
    #[cfg(windows)]
    return project_dirs.data_local_dir().join("run");
    #[cfg(unix)]
    project_dirs.runtime_dir().map_or_else(
        || {
            format!(
                "{}/{}-{}",
                std::env::temp_dir().to_string_lossy(),
                folder,
                rustix::process::getuid().as_raw()
            )
            .into()
        },
        std::path::Path::to_path_buf,
    )
}

// The name of the profile's folders, from RBW_PROFILE, which rbw and
// rbw-agent check with check_profile before anything else.
pub fn profile() -> String {
    folder_name(std::env::var_os("RBW_PROFILE").as_deref())
        .expect("RBW_PROFILE is checked at startup")
}

// Fails for an RBW_PROFILE that would put the profile's folders somewhere
// else than its own: with RBW_PROFILE=a/../.. the configuration folder would
// be the home folder, which rbw purge --all removes.
pub fn check_profile() -> Result<()> {
    folder_name(std::env::var_os("RBW_PROFILE").as_deref()).map(drop)
}

fn folder_name(profile: Option<&std::ffi::OsStr>) -> Result<String> {
    let Some(profile) = profile.filter(|profile| !profile.is_empty()) else {
        return Ok("rbw".to_string());
    };
    let invalid = |reason: &str| Error::InvalidProfile {
        reason: reason.to_string(),
    };
    let profile = profile
        .to_str()
        .ok_or_else(|| invalid("RBW_PROFILE isn't valid UTF-8"))?;
    if profile.contains('/') {
        return Err(invalid("RBW_PROFILE can't contain '/'"));
    }
    // also a path separator there, and the folder is part of a pipe's name
    #[cfg(windows)]
    if profile.contains(['\\', ':']) {
        return Err(invalid("RBW_PROFILE can't contain '\\' or ':'"));
    }
    // Windows drops these from the end of a folder's name, which would
    // then be another profile's
    #[cfg(windows)]
    if profile.ends_with(['.', ' ']) {
        return Err(invalid("RBW_PROFILE can't end with '.' or ' '"));
    }
    Ok(format!("rbw-{profile}"))
}

#[cfg(test)]
mod test {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn other_profiles_have_their_own_db_and_socket() {
        let socket = profile_socket_file(Some("work")).unwrap();
        assert_eq!(socket, runtime_dir_of("rbw-work").join("socket"));
        assert_ne!(socket, profile_socket_file(None).unwrap());
        assert_eq!(
            profile_socket_file(None).unwrap(),
            runtime_dir_of("rbw").join("socket")
        );
        let db = profile_db_file(Some("work"), "https://x", "me@x").unwrap();
        assert_eq!(
            db,
            cache_dir_of("rbw-work").join("https%3A%2F%2Fx:me@x.json")
        );
        assert!(profile_socket_file(Some("a/b")).is_err());
        assert!(profile_db_file(Some("a/b"), "default", "me@x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn profiles_stay_in_their_own_folders() {
        use std::os::unix::ffi::OsStrExt as _;

        let name = |profile: &[u8]| {
            folder_name(Some(std::ffi::OsStr::from_bytes(profile)))
        };
        assert_eq!(folder_name(None).unwrap(), "rbw");
        assert_eq!(name(b"").unwrap(), "rbw");
        assert_eq!(name(b"work").unwrap(), "rbw-work");
        assert_eq!(name(b"..").unwrap(), "rbw-..");
        for invalid in [&b"work/../.."[..], b"/", b"../x", b"\xff"] {
            assert!(
                matches!(name(invalid), Err(Error::InvalidProfile { .. })),
                "{invalid:?}"
            );
        }
    }
}
