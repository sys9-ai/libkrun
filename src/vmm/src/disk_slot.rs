// SPDX-License-Identifier: Apache-2.0
//! Binds disks to a running VM's empty block slots.
//!
//! A VM booted with empty slots (`krun_add_disk_slot`) serves disks that did
//! not exist when it booted. Each connection binds one disk: the client sends
//! the line `<how> <block_id>\n` and the disk's descriptor (SCM_RIGHTS) in one
//! message, then reads `OK <sectors>\n` or `ERROR <reason>\n`. `how` is `bind` or
//! `bind-at-reset`, after the methods of [`Block`]. The VMM never
//! opens a path for a bound disk, so the client both chooses the device and
//! proves its ownership; [`Block::bind`] states what the descriptor must be.
//!
//! A connection is served on the event-manager thread with a blocking read,
//! which only the VMM's own client, sending at once, can reach. That client
//! unlinks the socket once it has bound its disks, so for the rest of the VM's
//! life no unused slot can be bound and no connection can delay device events.
use std::fs::File;
use std::io::{self, IoSliceMut, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use devices::virtio::{Block, MmioTransport, TYPE_BLOCK};
use devices::DeviceType;
use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
use polly::event_manager::{EventManager, Subscriber};
use utils::epoll::{EpollEvent, EventSet};

use crate::Vmm;

/// The longest command: `bind ` and a block id.
const MAX_COMMAND_BYTES: usize = 256;

/// A local endpoint served on the event-manager thread, which therefore
/// dispatches no device event while a disk is bound.
pub struct DiskSlotEndpoint {
    listener: UnixListener,
    vmm: Arc<Mutex<Vmm>>,
}

impl DiskSlotEndpoint {
    pub fn bind(path: &Path, vmm: Arc<Mutex<Vmm>>) -> io::Result<Self> {
        let listener = crate::private_socket::bind_listener(path)?;
        Ok(Self { listener, vmm })
    }

    fn bind_disk(&self, stream: &UnixStream) -> io::Result<u64> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let (how, block_id, disk) = receive_bind(stream)?;
        let vmm = self.vmm.lock().unwrap();
        let bus = vmm
            .get_bus_device(DeviceType::Virtio(TYPE_BLOCK), &block_id)
            .ok_or_else(|| io::Error::other(format!("no block device {block_id}")))?;
        // Holding the transport orders the capacity change and the generation
        // bump against every guest read of the configuration space.
        let mut bus = bus.lock().unwrap();
        let transport = bus
            .as_mut_any()
            .downcast_mut::<MmioTransport>()
            .ok_or_else(|| io::Error::other("unsupported block transport"))?;
        let sectors = {
            let mut device = transport.locked_device();
            let block = device
                .as_mut_any()
                .downcast_mut::<Block>()
                .ok_or_else(|| io::Error::other(format!("{block_id} is not a block device")))?;
            match how.as_str() {
                "bind" => block.bind(disk)?,
                "bind-at-reset" => block.bind_at_reset(disk)?,
                _ => return Err(io::Error::other(format!("unknown command {how}"))),
            }
        };
        transport
            .notify_config_change()
            .map_err(|error| io::Error::other(format!("config change interrupt: {error:?}")))?;
        Ok(sectors)
    }
}

/// Receives one `<how> <block_id>\n` command and the one descriptor sent with it.
fn receive_bind(stream: &UnixStream) -> io::Result<(String, String, File)> {
    let mut command = [0u8; MAX_COMMAND_BYTES];
    let mut space = nix::cmsg_space!([std::os::fd::RawFd; 1]);
    let mut iov = [IoSliceMut::new(&mut command)];
    let message = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut space),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    let mut descriptors = Vec::new();
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = control {
            // SAFETY: each received descriptor is new and owned by nothing else.
            descriptors.extend(fds.into_iter().map(|fd| unsafe { File::from_raw_fd(fd) }));
        }
    }
    let (length, flags) = (message.bytes, message.flags);
    let truncated = flags.intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC);
    let [disk]: [File; 1] = descriptors
        .try_into()
        .map_err(|_| io::Error::other("expected exactly one disk descriptor"))?;
    let (how, block_id) = std::str::from_utf8(&command[..length])
        .ok()
        .filter(|_| !truncated)
        .and_then(|command| command.strip_suffix('\n'))
        .and_then(|command| command.split_once(' '))
        .filter(|(_, id)| !id.is_empty() && !id.contains(char::is_whitespace))
        .ok_or_else(|| io::Error::other("expected <how> <block_id>"))?;
    Ok((how.to_owned(), block_id.to_owned(), disk))
}

impl Subscriber for DiskSlotEndpoint {
    fn interest_list(&self) -> Vec<EpollEvent> {
        vec![EpollEvent::new(
            EventSet::IN,
            self.listener.as_raw_fd() as u64,
        )]
    }

    fn process(&mut self, _: &EpollEvent, _: &mut EventManager) {
        match self.listener.accept() {
            Ok((mut stream, _)) => {
                let reply = match self.bind_disk(&stream) {
                    Ok(sectors) => format!("OK {sectors}\n"),
                    Err(error) => {
                        error!("disk slot bind failed: {error}");
                        format!("ERROR {}\n", error.to_string().replace(['\n', '\r'], " "))
                    }
                };
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                if let Err(error) = stream.write_all(reply.as_bytes()) {
                    error!("disk slot reply failed: {error}");
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(error) => error!("disk slot accept failed: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{sendmsg, ControlMessage};
    use std::io::IoSlice;
    use std::os::fd::RawFd;
    use std::os::unix::fs::MetadataExt;

    fn send(command: &[u8], files: &[&File]) -> io::Result<(String, String, File)> {
        let (client, server) = UnixStream::pair().unwrap();
        let fds: Vec<RawFd> = files.iter().map(|file| file.as_raw_fd()).collect();
        let rights = [ControlMessage::ScmRights(&fds)];
        let controls: &[ControlMessage] = if fds.is_empty() { &[] } else { &rights };
        sendmsg::<()>(
            client.as_raw_fd(),
            &[IoSlice::new(command)],
            controls,
            MsgFlags::empty(),
            None,
        )
        .unwrap();
        receive_bind(&server)
    }

    #[test]
    fn a_bind_carries_one_block_id_and_one_descriptor() {
        let file = File::open("/dev/null").unwrap();
        let (how, block_id, received) = send(b"bind vdb\n", &[&file]).unwrap();
        assert_eq!((how.as_str(), block_id.as_str()), ("bind", "vdb"));
        assert_eq!(
            received.metadata().unwrap().ino(),
            file.metadata().unwrap().ino()
        );

        assert!(send(b"bind vdb\n", &[]).is_err());
        assert!(send(b"bind vdb\n", &[&file, &file]).is_err());
        assert!(send(b"bind vdb", &[&file]).is_err());
        assert!(send(b"bind \n", &[&file]).is_err());
        assert!(send(b"bind vdb vdc\n", &[&file]).is_err());
        assert!(send(b"freeze\n", &[&file]).is_err());
    }
}
