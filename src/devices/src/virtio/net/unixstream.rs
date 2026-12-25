use nix::sys::socket::{
    connect, getsockopt, recv, send, setsockopt, socket, sockopt, AddressFamily, MsgFlags,
    SockFlag, SockType, UnixAddr,
};
use std::{
    os::fd::{AsRawFd, OwnedFd, RawFd},
    path::PathBuf,
};

use crate::virtio::net::backend::ConnectError;

use super::backend::{NetBackend, ReadError, WriteError};
use super::VNET_HDR_LEN;

/// Each frame starts with the length of the ethernet frame as a big-endian u32, then the fields of
/// its `virtio_net_hdr` that carry offloads: `flags`, `gso_type`, `gso_size`, `csum_start` and
/// `csum_offset`, as the guest encodes them. So a proxy can pass on a frame that is not segmented
/// or has no checksum yet, in both directions. `hdr_len` is only a hint and `num_buffers` unused.
/// This takes exactly the place of the `virtio_net_hdr` in a frame buffer.
const FRAME_HEADER_LEN: usize = VNET_HDR_LEN;

pub struct Unixstream {
    fd: OwnedFd,
    // The header of the frame to read next, once that has been read
    expecting_frame: Option<[u8; FRAME_HEADER_LEN]>,
    // 0 if last write is fully complete, otherwise the length that was written
    last_partial_write_length: usize,
}

impl Unixstream {
    /// Create the backend with a pre-established connection to the userspace network proxy.
    pub fn new(fd: OwnedFd) -> Self {
        if let Err(e) = setsockopt(&fd, sockopt::SndBuf, &(16 * 1024 * 1024)) {
            log::warn!("Failed to increase SO_SNDBUF (performance may be decreased): {e}");
        }

        log::debug!(
            "network proxy socket (fd {fd:?}) buffer sizes: SndBuf={:?} RcvBuf={:?}",
            getsockopt(&fd, sockopt::SndBuf),
            getsockopt(&fd, sockopt::RcvBuf)
        );

        Self {
            fd,
            expecting_frame: None,
            last_partial_write_length: 0,
        }
    }

    /// Create the backend opening a connection to the userspace network proxy.
    pub fn open(path: PathBuf) -> Result<Self, ConnectError> {
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::empty(),
            None,
        )
        .map_err(ConnectError::CreateSocket)?;
        let peer_addr = UnixAddr::new(&path).map_err(ConnectError::InvalidAddress)?;
        connect(fd.as_raw_fd(), &peer_addr).map_err(ConnectError::Binding)?;

        if let Err(e) = setsockopt(&fd, sockopt::SndBuf, &(16 * 1024 * 1024)) {
            log::warn!("Failed to increase SO_SNDBUF (performance may be decreased): {e}");
        }

        log::debug!(
            "network socket (fd {fd:?}) buffer sizes: SndBuf={:?} RcvBuf={:?}",
            getsockopt(&fd, sockopt::SndBuf),
            getsockopt(&fd, sockopt::RcvBuf)
        );

        Ok(Self {
            fd,
            expecting_frame: None,
            last_partial_write_length: 0,
        })
    }

    /// Try to read until filling the whole slice.
    fn read_loop(&self, buf: &mut [u8], block_until_has_data: bool) -> Result<(), ReadError> {
        let mut bytes_read = 0;
        #[cfg(target_os = "linux")]
        let flags = MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL;
        #[cfg(target_os = "macos")]
        let flags = MsgFlags::MSG_DONTWAIT;

        if !block_until_has_data {
            let mut received = recv(self.fd.as_raw_fd(), buf, flags);
            while received == Err(nix::Error::EINTR) {
                received = recv(self.fd.as_raw_fd(), buf, flags);
            }
            match received {
                Ok(0) if !buf.is_empty() => return Err(ReadError::Internal(nix::Error::EPIPE)),
                Ok(size) => bytes_read += size,
                #[allow(unreachable_patterns)]
                Err(nix::Error::EAGAIN | nix::Error::EWOULDBLOCK) => {
                    return Err(ReadError::NothingRead)
                }
                Err(e) => return Err(ReadError::Internal(e)),
            }
        }

        #[cfg(target_os = "linux")]
        let flags = MsgFlags::MSG_WAITALL | MsgFlags::MSG_NOSIGNAL;
        #[cfg(target_os = "macos")]
        let flags = MsgFlags::MSG_WAITALL;

        while bytes_read < buf.len() {
            match recv(self.fd.as_raw_fd(), &mut buf[bytes_read..], flags) {
                #[allow(unreachable_patterns)]
                Err(nix::Error::EAGAIN | nix::Error::EWOULDBLOCK) => {
                    log::warn!("read_loop: unexpected EAGAIN/EWOULDBLOCK on blocking socket");
                    continue;
                }
                Err(nix::Error::EINTR) => continue,
                Err(e) => return Err(ReadError::Internal(e)),
                Ok(0) => return Err(ReadError::Internal(nix::Error::EPIPE)),
                Ok(size) => {
                    bytes_read += size;
                    //log::trace!("proxy recv {}/{}", bytes_read, buf.len());
                }
            }
        }

        Ok(())
    }

    fn write_loop(&mut self, buf: &[u8]) -> Result<(), WriteError> {
        let mut bytes_send = 0;

        #[cfg(target_os = "linux")]
        let flags = MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL;
        #[cfg(target_os = "macos")]
        let flags = MsgFlags::MSG_DONTWAIT;

        while bytes_send < buf.len() {
            match send(self.fd.as_raw_fd(), &buf[bytes_send..], flags) {
                Ok(size) => bytes_send += size,
                #[allow(unreachable_patterns)]
                Err(nix::Error::EAGAIN | nix::Error::EWOULDBLOCK) => {
                    if bytes_send == 0 {
                        return Err(WriteError::NothingWritten);
                    } else {
                        log::trace!(
                            "Wrote {bytes_send} bytes, but socket blocked, will need try_finish_write() to finish"
                        );

                        self.last_partial_write_length += bytes_send;
                        return Err(WriteError::PartialWrite);
                    }
                }
                Err(nix::Error::EINTR) => continue,
                Err(nix::Error::EPIPE) => return Err(WriteError::ProcessNotRunning),
                Err(e) => return Err(WriteError::Internal(e)),
            }
        }
        self.last_partial_write_length = 0;
        Ok(())
    }
}

impl NetBackend for Unixstream {
    /// Try to read a frame from the proxy. If no bytes are available reports ReadError::NothingRead
    fn read_frame(&mut self, buf: &mut [u8]) -> Result<usize, ReadError> {
        let header = match self.expecting_frame {
            Some(header) => header,
            None => {
                let mut header = [0u8; FRAME_HEADER_LEN];
                self.read_loop(&mut header, false)?;
                *self.expecting_frame.insert(header)
            }
        };
        let frame_length = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        let hdr_len = VNET_HDR_LEN;
        let (vnet_hdr, frame) = buf.split_at_mut(hdr_len);
        self.read_loop(&mut frame[..frame_length], false)?;
        vnet_hdr.fill(0);
        vnet_hdr[..2].copy_from_slice(&header[4..6]);
        vnet_hdr[4..10].copy_from_slice(&header[6..12]);
        self.expecting_frame = None;
        log::trace!("Read eth frame from network proxy: {frame_length} bytes");
        Ok(hdr_len + frame_length)
    }

    /// Try to write a frame to the proxy.
    /// (Will mutate and override parts of buf, with a frame header!)
    ///
    /// * `hdr_len` - specifies the size of any existing headers encapsulating the ethernet frame,
    ///   (such as vnet header), that can be overwritten. Must be >= FRAME_HEADER_LEN.
    /// * `buf` - the buffer to write to the proxy, `buf[..hdr_len]` may be overwritten
    ///
    /// If this function returns WriteError::PartialWrite, you have to finish the write using
    /// try_finish_write.
    fn write_frame(&mut self, hdr_len: usize, buf: &mut [u8]) -> Result<(), WriteError> {
        if self.last_partial_write_length != 0 {
            panic!("Cannot write a frame to the proxy, while a partial write is not resolved.");
        }
        assert!(
            hdr_len >= FRAME_HEADER_LEN,
            "Not enough space to write the frame header"
        );
        assert!(buf.len() > hdr_len);
        let frame_length = buf.len() - hdr_len;

        let vnet_hdr = &mut buf[hdr_len - VNET_HDR_LEN..hdr_len];
        vnet_hdr.copy_within(4..10, 6);
        vnet_hdr.copy_within(..2, 4);
        vnet_hdr[..4].copy_from_slice(&(frame_length as u32).to_be_bytes());

        self.write_loop(&buf[hdr_len - FRAME_HEADER_LEN..])?;
        Ok(())
    }

    fn has_unfinished_write(&self) -> bool {
        self.last_partial_write_length != 0
    }

    /// Try to finish a partial write
    ///
    /// If no partial write is required will do nothing and return Ok(())
    ///
    /// * `hdr_len` - must be the same value as passed to write_frame, that caused the partial write
    /// * `buf` - must be same buffer that was given to write_frame, that caused the partial write
    fn try_finish_write(&mut self, hdr_len: usize, buf: &[u8]) -> Result<(), WriteError> {
        if self.last_partial_write_length != 0 {
            let already_written = self.last_partial_write_length;
            log::trace!("Requested to finish partial write");
            self.write_loop(&buf[hdr_len - FRAME_HEADER_LEN + already_written..])?;
            log::debug!("Finished partial write ({already_written}bytes written before)")
        }

        Ok(())
    }

    fn raw_socket_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    // flags, gso_type, hdr_len, gso_size, csum_start, csum_offset, num_buffers
    const FROM_GUEST: [u8; VNET_HDR_LEN] = [1, 1, 54, 0, 0xa8, 5, 34, 0, 16, 0, 0, 0];
    const FRAME: &[u8] = b"an unsegmented frame";
    // length, flags, gso_type, gso_size, csum_start, csum_offset
    const ON_THE_WIRE: [u8; FRAME_HEADER_LEN] =
        [0, 0, 0, FRAME.len() as u8, 1, 1, 0xa8, 5, 34, 0, 16, 0];

    #[test]
    fn a_frame_keeps_its_offload_fields_in_both_directions() {
        let (ours, mut proxy) = UnixStream::pair().unwrap();
        let mut backend = Unixstream::new(ours.into());

        let mut buffer = [&FROM_GUEST[..], FRAME].concat();
        backend.write_frame(VNET_HDR_LEN, &mut buffer).unwrap();
        let mut sent = vec![0; FRAME_HEADER_LEN + FRAME.len()];
        proxy.read_exact(&mut sent).unwrap();
        assert_eq!(sent, [&ON_THE_WIRE[..], FRAME].concat());

        // The header may arrive before the rest of the frame.
        proxy.write_all(&ON_THE_WIRE).unwrap();
        let mut buffer = vec![0xff; 100];
        assert!(matches!(
            backend.read_frame(&mut buffer),
            Err(ReadError::NothingRead)
        ));
        proxy.write_all(FRAME).unwrap();
        let length = backend.read_frame(&mut buffer).unwrap();
        assert_eq!(length, VNET_HDR_LEN + FRAME.len());
        // hdr_len and num_buffers are not passed on.
        assert_eq!(
            buffer[..VNET_HDR_LEN],
            [1, 1, 0, 0, 0xa8, 5, 34, 0, 16, 0, 0, 0]
        );
        assert_eq!(&buffer[VNET_HDR_LEN..length], FRAME);

        // It may also end in the middle.
        proxy.write_all(&ON_THE_WIRE).unwrap();
        proxy.write_all(&FRAME[1..]).unwrap();
        drop(proxy);
        assert!(matches!(
            backend.read_frame(&mut buffer),
            Err(ReadError::Internal(nix::Error::EPIPE))
        ));
    }
}
