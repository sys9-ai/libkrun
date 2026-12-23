// SPDX-License-Identifier: Apache-2.0
//! CPU checkpoint primitives. The caller must additionally quiesce devices before
//! capturing RAM or publishing a complete checkpoint.
use std::io;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::vstate::{VcpuEvent, VcpuResponse, VmState};
use crate::Vmm;

pub(crate) struct CheckpointControl {
    pub(crate) paused: bool,
    devices_quiesced: bool,
    pub(crate) failed: bool,
    request_id: u64,
}

impl Default for CheckpointControl {
    fn default() -> Self {
        Self {
            paused: true,
            devices_quiesced: false,
            failed: false,
            request_id: 0,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct ExecutionState {
    vm: VmState,
    vcpus: Vec<Vec<u8>>,
}

impl Vmm {
    /// A failed pause or state operation permanently prohibits resuming this VMM.
    /// Its owner must terminate it rather than retry against ambiguous state.
    pub fn pause_vcpus(&mut self) -> io::Result<()> {
        if self.checkpoint_control.failed {
            return Err(io::Error::other("vCPU control previously failed"));
        }
        if self.checkpoint_control.paused {
            return Ok(());
        }
        self.checkpoint_control.failed = true;
        let deadline = Instant::now() + Duration::from_secs(1);
        for handle in &self.vcpus_handles {
            handle
                .send_event(VcpuEvent::Pause)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        for handle in &self.vcpus_handles {
            match handle.response_receiver().recv_deadline(deadline) {
                Ok(VcpuResponse::Paused) => (),
                response => {
                    return Err(io::Error::other(format!("vCPU pause failed: {response:?}")))
                }
            }
        }
        self.checkpoint_control.paused = true;
        self.checkpoint_control.failed = false;
        Ok(())
    }

    fn begin_state_operation(&mut self) -> io::Result<u64> {
        if self.checkpoint_control.failed || !self.checkpoint_control.paused {
            return Err(io::Error::other(
                "execution state requires an acknowledged vCPU pause",
            ));
        }
        self.checkpoint_control.failed = true;
        self.checkpoint_control.request_id = self
            .checkpoint_control
            .request_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("vCPU control request counter exhausted"))?;
        Ok(self.checkpoint_control.request_id)
    }

    pub fn capture_execution_state(&mut self) -> io::Result<ExecutionState> {
        let request_id = self.begin_state_operation()?;
        let deadline = Instant::now() + Duration::from_secs(1);
        for handle in &self.vcpus_handles {
            handle
                .send_event(VcpuEvent::CaptureState { request_id })
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        let mut vcpus = Vec::with_capacity(self.vcpus_handles.len());
        for handle in &self.vcpus_handles {
            match handle.response_receiver().recv_deadline(deadline) {
                Ok(VcpuResponse::CapturedState {
                    request_id: id,
                    result,
                }) if id == request_id => {
                    vcpus.push(result.map_err(io::Error::other)?);
                }
                response => {
                    return Err(io::Error::other(format!(
                        "vCPU capture failed: {response:?}"
                    )))
                }
            }
        }
        let vm = self
            .vm
            .save_state()
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.checkpoint_control.failed = false;
        Ok(ExecutionState { vm, vcpus })
    }

    pub fn restore_execution_state(&mut self, state: ExecutionState) -> io::Result<()> {
        if state.vcpus.len() != self.vcpus_handles.len() {
            return Err(io::Error::other(
                "checkpoint vCPU count differs from destination",
            ));
        }
        let request_id = self.begin_state_operation()?;
        self.vm
            .restore_state(&state.vm)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let deadline = Instant::now() + Duration::from_secs(1);
        for (handle, payload) in self.vcpus_handles.iter().zip(state.vcpus) {
            handle
                .send_event(VcpuEvent::RestoreState {
                    request_id,
                    payload,
                })
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        for handle in &self.vcpus_handles {
            match handle.response_receiver().recv_deadline(deadline) {
                Ok(VcpuResponse::RestoredState {
                    request_id: id,
                    result,
                }) if id == request_id => {
                    result.map_err(io::Error::other)?;
                }
                response => {
                    return Err(io::Error::other(format!(
                        "vCPU restore failed: {response:?}"
                    )))
                }
            }
        }
        self.vm
            .restore_clock(&state.vm)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.checkpoint_control.failed = false;
        Ok(())
    }
}

use devices::virtio::{MmioTransport, TransportSnapshot};
use devices::DeviceType;
use polly::event_manager::{EventManager, Subscriber};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use utils::epoll::{EpollEvent, EventSet};
use vm_memory::{Address, GuestMemory, GuestMemoryRegion};

const FORMAT: &str = "run9-libkrun-move-1";
const MAX_STATE_BYTES: usize = 128 * 1024 * 1024;
/// Bounds each step that waits for vCPUs or device workers. A worker stuck in
/// host I/O cannot be cancelled while it owns queue entries.
const STEP_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct MemoryRegionState {
    address: u64,
    length: u64,
}

#[derive(Serialize, Deserialize)]
struct SavedDevice {
    kind: u32,
    id: String,
    address: u64,
    state: TransportSnapshot,
    /// Files the backend saved beside its state: open files without a name.
    files: Vec<(String, Vec<u8>)>,
}

/// Everything of a paused VM except its RAM, whose transfer belongs to the
/// caller: it reads and writes RAM from outside, at the addresses of `layout`.
#[derive(Serialize, Deserialize)]
struct MachineState {
    format: String,
    host_profile: Vec<u32>,
    regions: Vec<MemoryRegionState>,
    execution: ExecutionState,
    devices: Vec<SavedDevice>,
}

fn host_profile() -> Vec<u32> {
    let mut result = Vec::new();
    // Exclude the APIC ID and logical CPU count in CPUID.1.EBX. They describe
    // the host scheduling location, not the compatibility of the saved state.
    for (leaf, subleaf) in [(0, 0), (1, 0), (7, 0), (0x80000001, 0), (0x80000007, 0)] {
        let value = std::arch::x86_64::__cpuid_count(leaf, subleaf);
        result.extend([
            value.eax,
            if leaf == 1 { 0 } else { value.ebx },
            value.ecx,
            value.edx,
        ]);
    }
    result
}

impl Vmm {
    /// Called on the event-manager thread. That thread must not dispatch more
    /// device events until capture completes and the devices are resumed.
    pub fn quiesce(&mut self) -> io::Result<()> {
        self.pause_vcpus()?;
        self.checkpoint_control.failed = true;
        for (kind, id, _) in self.mmio_device_manager.checkpoint_devices() {
            let mut bus = self
                .get_bus_device(DeviceType::Virtio(kind), &id)
                .unwrap()
                .lock()
                .unwrap();
            let transport = bus
                .as_mut_any()
                .downcast_mut::<MmioTransport>()
                .ok_or_else(|| io::Error::other("unsupported checkpoint device transport"))?;
            transport.quiesce()?;
        }
        self.checkpoint_control.failed = false;
        self.checkpoint_control.devices_quiesced = true;
        Ok(())
    }

    fn memory_regions(&self) -> Vec<MemoryRegionState> {
        self.guest_memory
            .iter()
            .map(|region| MemoryRegionState {
                address: region.start_addr().raw_value(),
                length: region.len(),
            })
            .collect()
    }

    /// One JSON line that tells the RAM mover where guest RAM is mapped in
    /// this process.
    fn layout(&self) -> String {
        let regions: Vec<String> = self
            .guest_memory
            .iter()
            .map(|region| {
                format!(
                    r#"{{"guest":{},"host":{},"length":{}}}"#,
                    region.start_addr().raw_value(),
                    region.as_ptr() as u64,
                    region.len()
                )
            })
            .collect();
        format!(r#"{{"regions":[{}]}}"#, regions.join(","))
    }

    fn capture_machine_state(&mut self, scratch: &Path) -> io::Result<Vec<u8>> {
        if !self.checkpoint_control.devices_quiesced {
            return Err(io::Error::other("machine state requires a quiesced VM"));
        }
        let mut devices = Vec::new();
        for (kind, id, address) in self.mmio_device_manager.checkpoint_devices() {
            let directory = scratch.join(format!("device-{address:x}"));
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&directory)?;
            let state = {
                let bus = self
                    .get_bus_device(DeviceType::Virtio(kind), &id)
                    .unwrap()
                    .lock()
                    .unwrap();
                bus.as_any()
                    .downcast_ref::<MmioTransport>()
                    .ok_or_else(|| io::Error::other("unsupported checkpoint transport"))?
                    .capture_state(&directory)?
            };
            let mut files = Vec::new();
            for entry in std::fs::read_dir(&directory)? {
                let entry = entry?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| io::Error::other("device file name is not UTF-8"))?;
                files.push((name, std::fs::read(entry.path())?));
            }
            devices.push(SavedDevice {
                kind,
                id,
                address,
                state,
                files,
            });
        }
        std::fs::remove_dir_all(scratch)?;
        let state = MachineState {
            format: FORMAT.into(),
            host_profile: host_profile(),
            regions: self.memory_regions(),
            execution: self.capture_execution_state()?,
            devices,
        };
        let encoded = bincode::serde::encode_to_vec(state, bincode::config::standard())
            .map_err(io::Error::other)?;
        if encoded.len() > MAX_STATE_BYTES {
            return Err(io::Error::other("machine state exceeds size limit"));
        }
        Ok(encoded)
    }

    fn restore_machine_state(&mut self, encoded: &[u8], scratch: &Path) -> io::Result<()> {
        let (state, consumed): (MachineState, usize) = bincode::serde::decode_from_slice(
            encoded,
            bincode::config::standard().with_limit::<MAX_STATE_BYTES>(),
        )
        .map_err(io::Error::other)?;
        if consumed != encoded.len() || state.format != FORMAT {
            return Err(io::Error::other("machine state format is incompatible"));
        }
        if state.host_profile != host_profile() {
            return Err(io::Error::other("host CPU is incompatible"));
        }
        if state.regions != self.memory_regions() {
            return Err(io::Error::other("memory topology differs"));
        }
        let expected = self.mmio_device_manager.checkpoint_devices();
        if state.devices.len() != expected.len()
            || state
                .devices
                .iter()
                .zip(&expected)
                .any(|(saved, (kind, id, address))| {
                    saved.kind != *kind || saved.id != *id || saved.address != *address
                })
        {
            return Err(io::Error::other("device topology differs"));
        }
        self.restore_execution_state(state.execution)?;
        self.checkpoint_control.failed = true;
        for saved in state.devices {
            let directory = scratch.join(format!("device-{:x}", saved.address));
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&directory)?;
            for (name, data) in &saved.files {
                if Path::new(name).file_name() != Some(name.as_ref()) {
                    return Err(io::Error::other("device file name is a path"));
                }
                std::fs::write(directory.join(name), data)?;
            }
            let mut bus = self
                .get_bus_device(DeviceType::Virtio(saved.kind), &saved.id)
                .unwrap()
                .lock()
                .unwrap();
            bus.as_mut_any()
                .downcast_mut::<MmioTransport>()
                .ok_or_else(|| io::Error::other("unsupported checkpoint transport"))?
                .restore_state(saved.state, &directory)?;
        }
        std::fs::remove_dir_all(scratch)?;
        self.checkpoint_control.failed = false;
        Ok(())
    }

    pub fn resume_checkpoint(&mut self) -> io::Result<()> {
        if self.checkpoint_control.failed {
            return Err(io::Error::other("checkpoint operation failed"));
        }
        self.checkpoint_control.failed = true;
        for (kind, id, _) in self.mmio_device_manager.checkpoint_devices() {
            let mut bus = self
                .get_bus_device(DeviceType::Virtio(kind), &id)
                .unwrap()
                .lock()
                .unwrap();
            let transport = bus
                .as_mut_any()
                .downcast_mut::<MmioTransport>()
                .ok_or_else(|| io::Error::other("unsupported checkpoint transport"))?;
            transport.resume()?;
        }
        self.checkpoint_control.failed = false;
        self.checkpoint_control.devices_quiesced = false;
        self.resume_vcpus()
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

/// Terminates the VMM unless dropped within `STEP_DEADLINE`.
struct StepDeadline {
    cancel: std::sync::mpsc::Sender<()>,
}

impl StepDeadline {
    fn start(step: &'static str) -> io::Result<Self> {
        let (cancel, receiver) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("move deadline".into())
            .spawn(move || {
                if matches!(
                    receiver.recv_timeout(STEP_DEADLINE),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    eprintln!("{step} exceeded {STEP_DEADLINE:?}; terminating the VMM");
                    std::process::exit(1);
                }
            })?;
        Ok(Self { cancel })
    }
}

impl Drop for StepDeadline {
    fn drop(&mut self) {
        let _ = self.cancel.send(());
    }
}

/// userfaultfd over all guest RAM. The VMM only creates it; whoever receives
/// the descriptor decides what faults mean. Closing it ends the registration.
mod uffd {
    use super::*;

    pub const MISSING: u64 = 1;
    pub const WRITE_PROTECT: u64 = 2;
    const FEATURE_WP_ASYNC: u64 = 1 << 15;
    const NEW: libc::c_ulong = 0xaa00;
    const API: libc::c_ulong = 0xc018_aa3f;
    const REGISTER: libc::c_ulong = 0xc020_aa00;

    #[repr(C)]
    struct Api {
        api: u64,
        features: u64,
        ioctls: u64,
    }

    #[repr(C)]
    struct Register {
        start: u64,
        length: u64,
        mode: u64,
        ioctls: u64,
    }

    /// `MISSING` reports faults on absent pages to the descriptor.
    /// `WRITE_PROTECT` lets the kernel resolve write faults by itself, so that
    /// PAGEMAP_SCAN can find the pages written since the last scan.
    ///
    /// `device` is /dev/userfaultfd, opened by the mover: a jailed VMM may
    /// not call userfaultfd(2), and only this process can cover its own RAM.
    pub fn register(vmm: &Vmm, device: std::fs::File, mode: u64) -> io::Result<OwnedFd> {
        // SAFETY: the request takes flags only and returns a new descriptor.
        let raw = unsafe {
            libc::ioctl(
                device.as_raw_fd(),
                NEW as _,
                libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just returned this descriptor to us alone.
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let mut api = Api {
            api: 0xaa,
            features: if mode == WRITE_PROTECT {
                FEATURE_WP_ASYNC
            } else {
                0
            },
            ioctls: 0,
        };
        // SAFETY: the argument matches struct uffdio_api.
        if unsafe { libc::ioctl(fd.as_raw_fd(), API as _, &mut api) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for region in vmm.guest_memory.iter() {
            let mut range = Register {
                start: region.as_ptr() as u64,
                length: region.len(),
                mode,
                ioctls: 0,
            };
            // SAFETY: the argument matches struct uffdio_register, and guest
            // RAM stays mapped until the process exits.
            if unsafe { libc::ioctl(fd.as_raw_fd(), REGISTER as _, &mut range) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(fd)
    }
}

/// Sends `OK\n` with one descriptor attached.
fn send_descriptor(stream: &UnixStream, fd: &OwnedFd) -> io::Result<()> {
    let payload = b"OK\n";
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut _,
        iov_len: payload.len(),
    };
    let mut control = [0u64; 4];
    // SAFETY: msghdr is plain data; every pointer below outlives sendmsg, and
    // `control` is aligned and large enough for one descriptor.
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(4) as _;
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(header)
            .cast::<i32>()
            .write_unaligned(fd.as_raw_fd());
        libc::sendmsg(stream.as_raw_fd(), &message, 0)
    };
    if sent != payload.len() as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_command(stream: &mut BufReader<UnixStream>) -> io::Result<Option<String>> {
    let mut command = Vec::new();
    let count = stream.by_ref().take(4097).read_until(b'\n', &mut command)?;
    if count == 0 {
        return Ok(None);
    }
    if command.pop() != Some(b'\n') {
        return Err(io::Error::other("incomplete move command"));
    }
    String::from_utf8(command)
        .map(Some)
        .map_err(io::Error::other)
}

/// Slows the guest down, so that a RAM copy can overtake its writes: of every
/// `PERIOD`, all vCPUs spend all but one part in `parts` outside the guest.
///
/// It lasts as long as the mover's connection and this value, so neither a
/// mover that died nor a VM that resumes after a freeze leaves a slow guest.
struct Throttle {
    connection: UnixStream,
}

impl Throttle {
    const PERIOD: Duration = Duration::from_millis(10);

    fn start(connection: UnixStream, parts: u32, vmm: Arc<Mutex<Vmm>>) -> io::Result<Self> {
        if !(2..=100).contains(&parts) {
            return Err(io::Error::other("a throttle is 2 to 100 parts"));
        }
        connection.set_nonblocking(true)?;
        let mut watched = connection.try_clone()?;
        std::thread::Builder::new()
            .name("move throttle".into())
            .spawn(move || loop {
                {
                    // `drop` runs under this lock too, so no rest follows it.
                    let vmm = vmm.lock().unwrap();
                    match watched.read(&mut [0]) {
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                        _ => return,
                    }
                    let until = Instant::now() + Self::PERIOD - Self::PERIOD / parts;
                    for vcpu in &vmm.vcpus_handles {
                        if let Err(error) = vcpu.send_event(VcpuEvent::Rest { until }) {
                            error!("cannot throttle a vCPU: {error}");
                            return;
                        }
                    }
                }
                std::thread::sleep(Self::PERIOD);
            })?;
        Ok(Self { connection })
    }
}

impl Drop for Throttle {
    fn drop(&mut self) {
        // It fails only when the mover has closed the connection already.
        let _ = self.connection.shutdown(std::net::Shutdown::Both);
    }
}

/// The source side of a move. Commands are lines on a private Unix socket:
///
/// - `layout`: where guest RAM is mapped, as JSON.
/// - `track`: after `OK`, receive /dev/userfaultfd, then send a userfaultfd that makes PAGEMAP_SCAN report written pages.
/// - `throttle <parts>`: let the guest run only one part in that many of the
///   time, until this connection closes, the next `throttle` or `freeze`.
/// - `freeze`: pause vCPUs and devices. From here on the event-manager thread
///   stays in this module, so no guest device callback can run.
/// - `state`: everything except RAM, as `OK <length>` and that many bytes.
/// - `resume`: continue here.
///
/// A frozen VM outlives its connection. Only a caller that knows which host
/// owns the disks may decide between `resume` and ending this process, so a
/// lost caller leaves the VM frozen for the next one.
pub struct CheckpointEndpoint {
    listener: UnixListener,
    vmm: Arc<Mutex<Vmm>>,
    scratch: std::path::PathBuf,
    throttle: Option<Throttle>,
}

impl CheckpointEndpoint {
    pub fn bind(path: &Path, vmm: Arc<Mutex<Vmm>>) -> io::Result<Self> {
        Ok(Self {
            listener: crate::private_socket::bind_listener(path)?,
            vmm,
            scratch: path.with_extension("scratch"),
            throttle: None,
        })
    }

    /// Serves one connection. `frozen` carries over to the next one.
    fn serve(&mut self, stream: UnixStream, frozen: &mut bool) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        let mut stream = BufReader::new(stream);
        while let Some(command) = read_command(&mut stream)? {
            let mut vmm = self.vmm.lock().unwrap();
            let command = command.split_once(' ').unwrap_or((&command, ""));
            match (command, *frozen) {
                (("layout", ""), _) => writeln!(stream.get_mut(), "{}", vmm.layout())?,
                (("track", ""), false) => {
                    stream.get_mut().write_all(b"OK\n")?;
                    let device = receive_descriptor(stream.get_ref())?;
                    let fd = uffd::register(&vmm, device, uffd::WRITE_PROTECT)?;
                    send_descriptor(stream.get_ref(), &fd)?;
                }
                (("throttle", parts), false) => {
                    let parts = parts.parse().map_err(io::Error::other)?;
                    let connection = stream.get_ref().try_clone()?;
                    self.throttle = Some(Throttle::start(connection, parts, self.vmm.clone())?);
                    stream.get_mut().write_all(b"OK\n")?;
                }
                (("freeze", ""), false) => {
                    let _deadline = StepDeadline::start("freeze")?;
                    if let Err(error) = vmm.quiesce() {
                        // Some workers may have stopped: this VM cannot go on.
                        eprintln!("freeze failed; terminating the VMM: {error}");
                        std::process::exit(1);
                    }
                    self.throttle = None;
                    *frozen = true;
                    stream.get_mut().write_all(b"OK\n")?;
                }
                (("state", ""), true) => {
                    let _deadline = StepDeadline::start("state capture")?;
                    let state = vmm.capture_machine_state(&self.scratch)?;
                    writeln!(stream.get_mut(), "OK {}", state.len())?;
                    stream.get_mut().write_all(&state)?;
                }
                (("resume", ""), true) => {
                    vmm.resume_checkpoint()?;
                    *frozen = false;
                    stream.get_mut().write_all(b"OK\n")?;
                    return Ok(());
                }
                _ => return Err(io::Error::other(format!("unexpected command {command:?}"))),
            }
            // Before a freeze, one connection carries one command: the
            // event-manager thread must return to its devices.
            if !*frozen {
                return Ok(());
            }
        }
        Ok(())
    }
}

impl Subscriber for CheckpointEndpoint {
    fn interest_list(&self) -> Vec<EpollEvent> {
        vec![EpollEvent::new(
            EventSet::IN,
            self.listener.as_raw_fd() as u64,
        )]
    }

    fn process(&mut self, _: &EpollEvent, _: &mut EventManager) {
        let mut frozen = false;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let reply = stream.try_clone();
                    if let Err(error) = self.serve(stream, &mut frozen) {
                        let message = error.to_string().replace(['\n', '\r'], " ");
                        error!("move command failed: {message}");
                        if let Ok(mut reply) = reply {
                            let _ = writeln!(reply, "ERROR {message}");
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if frozen {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                Err(error) => error!("move socket accept failed: {error}"),
            }
            if !frozen {
                return;
            }
        }
    }
}

/// Receives one descriptor sent with a single byte.
fn receive_descriptor(stream: &UnixStream) -> io::Result<std::fs::File> {
    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags};
    let mut byte = [0u8];
    let mut space = nix::cmsg_space!([std::os::fd::RawFd; 1]);
    let mut iov = [io::IoSliceMut::new(&mut byte)];
    let message = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut space),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = control {
            if let [fd] = fds[..] {
                // SAFETY: the received descriptor is new and owned by nothing else.
                return Ok(unsafe { std::fs::File::from_raw_fd(fd) });
            }
        }
    }
    Err(io::Error::other("expected exactly one descriptor"))
}

/// Runs `change` on one virtio device.
fn with_device<D: 'static, R>(
    vmm: &Vmm,
    kind: u32,
    id: &str,
    change: impl FnOnce(&mut D) -> io::Result<R>,
) -> io::Result<R> {
    let bus = vmm
        .get_bus_device(DeviceType::Virtio(kind), id)
        .ok_or_else(|| io::Error::other(format!("no virtio device {id}")))?;
    let mut bus = bus.lock().unwrap();
    let transport = bus
        .as_mut_any()
        .downcast_mut::<MmioTransport>()
        .ok_or_else(|| io::Error::other("unsupported virtio transport"))?;
    let mut device = transport.locked_device();
    change(
        device
            .as_mut_any()
            .downcast_mut()
            .ok_or_else(|| io::Error::other(format!("{id} is another kind of device")))?,
    )
}

#[cfg(feature = "blk")]
fn change_block(
    vmm: &Vmm,
    id: &str,
    change: impl FnOnce(&mut devices::virtio::Block) -> io::Result<()>,
) -> io::Result<()> {
    with_device(vmm, devices::virtio::TYPE_BLOCK, id, change)
}

/// Waits until host connections reach the guest again, so that whoever is told
/// that this VM runs can connect at once.
fn wait_for_vsock_reset(vmm: &Vmm) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !with_device(
        vmm,
        devices::virtio::TYPE_VSOCK,
        "vsock",
        |vsock: &mut devices::virtio::Vsock| Ok(vsock.guest_handled_reset()),
    )? {
        if Instant::now() > deadline {
            // It runs, and no other host may run it: keep it.
            eprintln!("the guest has not handled its vsock reset for 10 s");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// The target side of a move: a VM that was built paused with empty RAM.
/// It accepts one mover on `socket`, sends its `layout` line, then obeys:
///
/// - `faults`: after `OK`, receive /dev/userfaultfd, then send a userfaultfd that reports faults on absent RAM.
/// - `bind <block id>`: after `OK`, receive a block device's descriptor for an
///   empty slot. The disk reaches this host only once the source is paused.
/// - `reopen <block id>`: the image file has its final content now.
/// - `state <length>`: restore that many following bytes.
/// - `run`: resume the vCPUs; returns.
///
/// RAM may arrive before `state` or after `run`; that is the caller's scheme.
pub fn receive(socket: &Path, vmm: &Arc<Mutex<Vmm>>) -> io::Result<()> {
    let listener = crate::private_socket::bind_listener(socket)?;
    listener.set_nonblocking(false)?;
    let (stream, _) = listener.accept()?;
    let mut reply = stream.try_clone()?;
    receive_commands(BufReader::new(stream), socket, vmm).inspect_err(|error| {
        let _ = writeln!(
            reply,
            "ERROR {}",
            error.to_string().replace(['\n', '\r'], " ")
        );
    })
}

fn receive_commands(
    mut stream: BufReader<UnixStream>,
    socket: &Path,
    vmm: &Arc<Mutex<Vmm>>,
) -> io::Result<()> {
    writeln!(stream.get_mut(), "{}", vmm.lock().unwrap().layout())?;
    let mut restored = false;
    while let Some(command) = read_command(&mut stream)? {
        let mut vmm = vmm.lock().unwrap();
        match command.split_once(' ').unwrap_or((&command, "")) {
            ("faults", "") => {
                stream.get_mut().write_all(b"OK\n")?;
                let device = receive_descriptor(stream.get_ref())?;
                let fd = uffd::register(&vmm, device, uffd::MISSING)?;
                send_descriptor(stream.get_ref(), &fd)?;
            }
            #[cfg(feature = "blk")]
            ("bind", id) if !restored => {
                stream.get_mut().write_all(b"OK\n")?;
                let disk = receive_descriptor(stream.get_ref())?;
                // The restored driver knows the capacity already, so no
                // configuration change is announced.
                change_block(&vmm, id, |block| block.bind(disk).map(|_| ()))?;
                stream.get_mut().write_all(b"OK\n")?;
            }
            #[cfg(feature = "blk")]
            ("reopen", id) if !restored => {
                change_block(&vmm, id, |block| block.reopen())?;
                stream.get_mut().write_all(b"OK\n")?;
            }
            ("state", length) if !restored => {
                let length: usize = length.parse().map_err(io::Error::other)?;
                if length > MAX_STATE_BYTES {
                    return Err(io::Error::other("machine state exceeds size limit"));
                }
                let mut state = vec![0; length];
                stream.read_exact(&mut state)?;
                vmm.restore_machine_state(&state, &socket.with_extension("scratch"))?;
                restored = true;
                stream.get_mut().write_all(b"OK\n")?;
            }
            ("run", "") if restored => {
                vmm.resume_vcpus()
                    .map_err(|e| io::Error::other(e.to_string()))?;
                stream.get_mut().write_all(b"OK\n")?;
                return wait_for_vsock_reset(&vmm);
            }
            _ => return Err(io::Error::other(format!("unexpected command {command:?}"))),
        }
    }
    Err(io::Error::other("the mover left before this VM could run"))
}
