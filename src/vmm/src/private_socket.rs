// SPDX-License-Identifier: Apache-2.0
//! Local control endpoints that only the VMM's user can connect to.
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixListener;
use std::path::Path;

use nix::sys::socket::{
    bind, listen, socket, AddressFamily, Backlog, SockFlag, SockType, UnixAddr,
};
use nix::sys::stat::{fchmod, Mode};

/// Listen on a new non-blocking Unix socket at `path`, mode 0600.
///
/// Linux creates the socket file with the mode of the socket's inode, so the
/// mode is set before bind: setting it on the path afterwards would leave a
/// window in which the umask's mode admits other users.
pub(crate) fn bind_listener(path: &Path) -> io::Result<UnixListener> {
    let socket = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?;
    fchmod(&socket, Mode::S_IRUSR | Mode::S_IWUSR)?;
    bind(socket.as_raw_fd(), &UnixAddr::new(path)?)?;
    listen(&socket, Backlog::MAXCONN)?;
    Ok(UnixListener::from(socket))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_socket_file_is_created_private() {
        let directory = utils::tempdir::TempDir::new().unwrap();
        let path = directory.as_path().join("control.sock");
        let _listener = bind_listener(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
