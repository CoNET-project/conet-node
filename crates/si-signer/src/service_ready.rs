//! Notify the service manager after this process binds its required listeners.

use std::io;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;

/// A directly invoked binary can run without systemd. A configured but unusable notification
/// socket is an error so a managed service cannot silently skip its readiness signal.
pub fn notify() -> io::Result<()> {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    send(Path::new(&path))
}

fn send(path: &Path) -> io::Result<()> {
    let address = socket_addr(path)?;
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    Ok(())
}

fn socket_addr(path: &Path) -> io::Result<SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::ffi::OsStrExt;
        if let Some(name) = path.as_os_str().as_bytes().strip_prefix(b"@") {
            return SocketAddr::from_abstract_name(name);
        }
    }
    SocketAddr::from_pathname(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn assert_ready(socket: UnixDatagram) {
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut message = [0; 64];
        let size = socket.recv(&mut message).unwrap();
        assert_eq!(&message[..size], b"READY=1");
    }

    #[test]
    fn filesystem_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let socket = UnixDatagram::bind(&path).unwrap();
        send(&path).unwrap();
        assert_ready(socket);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abstract_socket() {
        let name = format!("@conet-test-notify-{}", std::process::id());
        let path = Path::new(&name);
        let socket = UnixDatagram::bind_addr(&socket_addr(path).unwrap()).unwrap();
        send(path).unwrap();
        assert_ready(socket);
    }
}
