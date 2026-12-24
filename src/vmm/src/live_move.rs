// SPDX-License-Identifier: Apache-2.0
//! Moving a running VM to a VMM on another host.
//!
//! A mover process on each host drives its VMM over a private Unix socket: the
//! source through [`MoveEndpoint`], the target through [`MoveInEndpoint`]. The
//! VMM hands over everything except guest RAM, which the movers copy themselves,
//! and the disks' content, whose owner decides which host may go on.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use devices::virtio::{MmioTransport, TransportSnapshot, VirtioDevice};
use devices::DeviceType;
use polly::event_manager::{EventManager, Subscriber};
use serde::{Deserialize, Serialize};
use utils::epoll::{EpollEvent, EventSet};
use vm_memory::{Address, GuestMemory, GuestMemoryRegion};

use crate::vstate::{VcpuEvent, VcpuResponse, VmState};
use crate::Vmm;

const FORMAT: &str = "run9-libkrun-move-1";
const MAX_STATE_BYTES: usize = 128 * 1024 * 1024;
/// A vCPU answers between two exits from the guest, so one that takes longer is
/// stuck in host code.
const VCPU_DEADLINE: Duration = Duration::from_secs(1);
/// A mover sends each command whole. The event-manager thread must not wait
/// longer for one that hangs, because the guest's devices wait with it.
const MOVER_LIMIT: Duration = Duration::from_secs(10);

/// Whether the vCPUs run, and which request their next answers belong to.
pub(crate) struct ExecutionControl {
    pub(crate) paused: bool,
    request_id: u64,
}

impl Default for ExecutionControl {
    fn default() -> Self {
        Self {
            paused: true,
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
    /// Pauses every vCPU, or none.
    pub fn pause_vcpus(&mut self) -> io::Result<()> {
        if self.execution_control.paused {
            return Ok(());
        }
        self.execution_control.paused = true;
        let deadline = Instant::now() + VCPU_DEADLINE;
        let paused = self
            .vcpus_handles
            .iter()
            .try_for_each(|handle| handle.send_event(VcpuEvent::Pause))
            .map_err(|e| io::Error::other(e.to_string()))
            .and_then(|()| {
                self.vcpus_handles.iter().try_for_each(|handle| {
                    match handle.response_receiver().recv_deadline(deadline) {
                        Ok(VcpuResponse::Paused) => Ok(()),
                        response => {
                            Err(io::Error::other(format!("vCPU pause failed: {response:?}")))
                        }
                    }
                })
            });
        if paused.is_err() {
            self.resume_vcpus()
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        paused
    }

    fn next_request_id(&mut self) -> io::Result<u64> {
        if !self.execution_control.paused {
            return Err(io::Error::other("execution state requires paused vCPUs"));
        }
        self.execution_control.request_id += 1;
        Ok(self.execution_control.request_id)
    }

    /// Reads the state of paused vCPUs. Failing leaves them as they were.
    pub fn capture_execution_state(&mut self) -> io::Result<ExecutionState> {
        let request_id = self.next_request_id()?;
        let deadline = Instant::now() + VCPU_DEADLINE;
        for handle in &self.vcpus_handles {
            handle
                .send_event(VcpuEvent::CaptureState { request_id })
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        let mut vcpus = Vec::with_capacity(self.vcpus_handles.len());
        for handle in &self.vcpus_handles {
            loop {
                match handle.response_receiver().recv_deadline(deadline) {
                    Ok(VcpuResponse::CapturedState {
                        request_id: id,
                        result,
                    }) if id == request_id => {
                        vcpus.push(result.map_err(io::Error::other)?);
                        break;
                    }
                    // The late answer to a capture that was given up.
                    Ok(VcpuResponse::CapturedState { .. }) => (),
                    response => {
                        return Err(io::Error::other(format!(
                            "vCPU capture failed: {response:?}"
                        )))
                    }
                }
            }
        }
        let vm = self
            .vm
            .save_state()
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(ExecutionState { vm, vcpus })
    }

    /// Gives paused vCPUs this state. A VM that failed it must not run.
    pub fn restore_execution_state(&mut self, state: ExecutionState) -> io::Result<()> {
        if state.vcpus.len() != self.vcpus_handles.len() {
            return Err(io::Error::other("the VM has another number of vCPUs"));
        }
        let request_id = self.next_request_id()?;
        self.vm
            .restore_state(&state.vm)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let deadline = Instant::now() + VCPU_DEADLINE;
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
        Ok(())
    }
}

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
    host_profile: String,
    regions: Vec<MemoryRegionState>,
    execution: ExecutionState,
    devices: Vec<SavedDevice>,
}

/// What a host must offer to run the state of a VM of another host, as text.
/// Two hosts with the same text can exchange running VMs.
///
/// It holds what KVM restores: the CPU features a guest may be using, the
/// layout of their registers and the MSRs that travel. Model, stepping, clock
/// speed, cores and caches are left out: a moved guest keeps the CPUID it
/// booted with.
pub fn host_profile() -> io::Result<String> {
    use kvm_ioctls::{Cap, Kvm};
    use std::fmt::Write;

    let kvm = Kvm::new().map_err(io::Error::from)?;
    let supported = kvm
        .get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
        .map_err(io::Error::from)?;
    let mut profile = String::new();
    for entry in supported.as_slice() {
        let (eax, ebx, ecx, edx) = (entry.eax, entry.ebx, entry.ecx, entry.edx);
        let registers = match (entry.function, entry.index) {
            // The vendor.
            (0, _) => vec![ebx, ecx, edx],
            // EAX is the model, EBX the CPU that answered.
            (1, _) => vec![ecx, edx],
            // EBX is the size for the features this very CPU has enabled now.
            (0xd, 0 | 1) => vec![eax, ecx, edx],
            // Features, XSAVE components, performance counters, processor
            // trace, AMX tiles, AVX10, and KVM's own features.
            (7 | 0xa | 0xd | 0x14 | 0x1d | 0x1e | 0x24, _)
            | (0x4000_0001, _)
            | (0x8000_0001 | 0x8000_0007 | 0x8000_0008 | 0x8000_0021, _) => {
                vec![eax, ebx, ecx, edx]
            }
            _ => continue,
        };
        write!(profile, "{:x}.{:x}", entry.function, entry.index).unwrap();
        for register in registers {
            write!(profile, ":{register:x}").unwrap();
        }
        profile.push(' ');
    }
    let mut msrs = kvm
        .get_msr_index_list()
        .map_err(io::Error::from)?
        .as_slice()
        .to_vec();
    msrs.sort_unstable();
    profile.push_str("msr");
    for msr in msrs {
        write!(profile, ":{msr:x}").unwrap();
    }
    // Without TSC scaling a guest's clock runs at the speed of the host.
    if !kvm.check_extension(Cap::TscControl) {
        let vcpu = kvm
            .create_vm()
            .and_then(|vm| vm.create_vcpu(0))
            .map_err(io::Error::from)?;
        let mhz = vcpu.get_tsc_khz().map_err(io::Error::from)?.div_ceil(1000);
        write!(profile, " tsc:{mhz}").unwrap();
    }
    Ok(profile)
}

impl Vmm {
    /// Pauses the vCPUs and stops every device. It fails if a request that a
    /// device already took does not end in time, because it cannot be taken
    /// back. `unquiesce` must follow, also after an error.
    ///
    /// Called on the event-manager thread. That thread must not dispatch more
    /// device events until the devices are resumed.
    pub fn quiesce(&mut self) -> io::Result<()> {
        self.pause_vcpus()?;
        for (kind, id, _) in self.mmio_device_manager.movable_devices() {
            let mut bus = self
                .get_bus_device(DeviceType::Virtio(kind), &id)
                .unwrap()
                .lock()
                .unwrap();
            let transport = bus
                .as_mut_any()
                .downcast_mut::<MmioTransport>()
                .ok_or_else(|| io::Error::other("unsupported device transport"))?;
            transport.quiesce()?;
        }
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
        if scratch.exists() {
            // Left by a capture that failed.
            std::fs::remove_dir_all(scratch)?;
        }
        let mut devices = Vec::new();
        for (kind, id, address) in self.mmio_device_manager.movable_devices() {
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
                    .ok_or_else(|| io::Error::other("unsupported device transport"))?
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
            host_profile: host_profile()?,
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
        if state.host_profile != host_profile()? {
            return Err(io::Error::other("host CPU is incompatible"));
        }
        if state.regions != self.memory_regions() {
            return Err(io::Error::other("memory topology differs"));
        }
        let expected = self.mmio_device_manager.movable_devices();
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
                .ok_or_else(|| io::Error::other("unsupported device transport"))?
                .restore_state(saved.state, &directory)?;
        }
        std::fs::remove_dir_all(scratch)?;
        Ok(())
    }

    /// Undoes `quiesce`, also one that stopped only some devices. A VM that
    /// cannot go on has failed, and ends here instead of standing still for good.
    pub fn unquiesce(&mut self) {
        let resumed = self.resume_devices().and_then(|()| {
            self.resume_vcpus()
                .map_err(|e| io::Error::other(e.to_string()))
        });
        if let Err(error) = resumed {
            eprintln!("the paused VM cannot go on: {error}");
            // Without the exit observers, which would wait for its devices.
            // SAFETY: it only ends this process.
            unsafe { libc::_exit(crate::FC_EXIT_CODE_GENERIC_ERROR.into()) };
        }
    }

    fn resume_devices(&mut self) -> io::Result<()> {
        for (kind, id, _) in self.mmio_device_manager.movable_devices() {
            let mut bus = self
                .get_bus_device(DeviceType::Virtio(kind), &id)
                .unwrap()
                .lock()
                .unwrap();
            let transport = bus
                .as_mut_any()
                .downcast_mut::<MmioTransport>()
                .ok_or_else(|| io::Error::other("unsupported device transport"))?;
            transport.resume()?;
        }
        Ok(())
    }
}

/// Tracking of written pages, by a userfaultfd over all guest RAM. Closing the
/// descriptor ends it.
mod uffd {
    use super::*;

    const MODE_WRITE_PROTECT: u64 = 2;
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

    /// The kernel resolves write faults by itself, and PAGEMAP_SCAN finds the
    /// pages written since the last scan.
    ///
    /// `device` is /dev/userfaultfd, opened by the mover: a jailed VMM may
    /// not call userfaultfd(2), and only this process can cover its own RAM.
    pub fn register(vmm: &Vmm, device: std::fs::File) -> io::Result<OwnedFd> {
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
            features: FEATURE_WP_ASYNC,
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
                mode: MODE_WRITE_PROTECT,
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
/// - `track`: after `OK`, receive /dev/userfaultfd, then send a userfaultfd
///   that makes PAGEMAP_SCAN report written pages.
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
pub struct MoveEndpoint {
    listener: UnixListener,
    vmm: Arc<Mutex<Vmm>>,
    scratch: std::path::PathBuf,
    throttle: Option<Throttle>,
}

impl MoveEndpoint {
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
        // A frozen guest waits for its mover anyway, however long that copies.
        let limit = (!*frozen).then_some(MOVER_LIMIT);
        let mut stream = commands(stream, limit)?;
        while let Some(command) = read_command(&mut stream)? {
            let mut vmm = self.vmm.lock().unwrap();
            let command = command.split_once(' ').unwrap_or((&command, ""));
            match (command, *frozen) {
                (("layout", ""), _) => writeln!(stream.get_mut(), "{}", vmm.layout())?,
                (("track", ""), false) => {
                    stream.get_mut().write_all(b"OK\n")?;
                    let device = receive_descriptor(stream.get_ref())?;
                    let fd = uffd::register(&vmm, device)?;
                    send_descriptor(stream.get_ref(), &fd)?;
                }
                (("throttle", parts), false) => {
                    let parts = parts.parse().map_err(io::Error::other)?;
                    let connection = stream.get_ref().try_clone()?;
                    self.throttle = Some(Throttle::start(connection, parts, self.vmm.clone())?);
                    stream.get_mut().write_all(b"OK\n")?;
                }
                (("freeze", ""), false) => {
                    if let Err(error) = vmm.quiesce() {
                        vmm.unquiesce();
                        return Err(error);
                    }
                    *frozen = true;
                    self.throttle = None;
                    stream.get_ref().set_read_timeout(None)?;
                    stream.get_mut().write_all(b"OK\n")?;
                }
                (("state", ""), true) => {
                    let state = vmm.capture_machine_state(&self.scratch)?;
                    writeln!(stream.get_mut(), "OK {}", state.len())?;
                    stream.get_mut().write_all(&state)?;
                }
                (("resume", ""), true) => {
                    vmm.unquiesce();
                    *frozen = false;
                    stream.get_mut().write_all(b"OK\n")?;
                    return Ok(());
                }
                // Repeated because the first reply was lost.
                (("resume", ""), false) => stream.get_mut().write_all(b"OK\n")?,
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

impl Subscriber for MoveEndpoint {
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
                        report(reply, &error);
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

fn report(reply: io::Result<UnixStream>, error: &io::Error) {
    let message = error.to_string().replace(['\n', '\r'], " ");
    error!("move command failed: {message}");
    if let Ok(mut reply) = reply {
        let _ = writeln!(reply, "ERROR {message}");
    }
}

/// Reads a mover's commands from its connection, each within `limit`.
fn commands(stream: UnixStream, limit: Option<Duration>) -> io::Result<BufReader<UnixStream>> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(limit)?;
    stream.set_write_timeout(Some(MOVER_LIMIT))?;
    Ok(BufReader::new(stream))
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

fn with_vsock<R>(
    vmm: &Vmm,
    change: impl FnOnce(&mut devices::virtio::Vsock) -> io::Result<R>,
) -> io::Result<R> {
    with_device(vmm, devices::virtio::TYPE_VSOCK, "vsock", change)
}

/// The target side of a move: a VM that was built paused with empty RAM. Its
/// disks are bound to empty slots (see [`crate::disk_slot`]), and the caller
/// writes its RAM from outside. A connection carries one command:
///
/// - `layout`: where guest RAM is mapped, as JSON.
/// - `reopen <block id>`: the image file has its final content now.
/// - `state <length>`: load that many following bytes. Every device has its
///   state then, and none acts on it yet. Whatever could keep the guest from
///   going on here fails now, while it still can go on where it was.
/// - `run`: let the guest go on here. It answers `OK` once the guest takes
///   connections, and until then an error, so callers repeat it.
///
/// Once the state is loaded this VM may be the only one that can go on, so it
/// outlives any caller: whoever connects next can say `run`.
pub struct MoveInEndpoint {
    listener: UnixListener,
    socket: std::path::PathBuf,
    vmm: Arc<Mutex<Vmm>>,
    phase: Phase,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    /// Also after a state that did not arrive whole: such a VM never runs.
    Empty,
    Loaded,
    Running,
}

impl MoveInEndpoint {
    pub fn bind(path: &Path, vmm: Arc<Mutex<Vmm>>) -> io::Result<Self> {
        Ok(Self {
            listener: crate::private_socket::bind_listener(path)?,
            socket: path.to_owned(),
            vmm,
            phase: Phase::Empty,
        })
    }

    fn serve(&mut self, stream: UnixStream) -> io::Result<()> {
        let mut stream = commands(stream, Some(MOVER_LIMIT))?;
        let Some(command) = read_command(&mut stream)? else {
            return Ok(());
        };
        let mut vmm = self.vmm.lock().unwrap();
        let command = command.split_once(' ').unwrap_or((&command, ""));
        match (command, self.phase) {
            (("layout", ""), _) => writeln!(stream.get_mut(), "{}", vmm.layout())?,
            #[cfg(feature = "blk")]
            (("reopen", id), Phase::Empty) => {
                with_device(
                    &vmm,
                    devices::virtio::TYPE_BLOCK,
                    id,
                    |block: &mut devices::virtio::Block| block.reopen(),
                )?;
                stream.get_mut().write_all(b"OK\n")?;
            }
            (("state", length), Phase::Empty) => {
                let length: usize = length.parse().map_err(io::Error::other)?;
                if length > MAX_STATE_BYTES {
                    return Err(io::Error::other("machine state exceeds size limit"));
                }
                let mut state = vec![0; length];
                stream.read_exact(&mut state)?;
                vmm.restore_machine_state(&state, &self.socket.with_extension("scratch"))?;
                with_vsock(&vmm, |vsock| {
                    if vsock.is_activated() {
                        return Ok(());
                    }
                    Err(io::Error::other("the guest does not use its vsock yet"))
                })?;
                self.phase = Phase::Loaded;
                stream.get_mut().write_all(b"OK\n")?;
            }
            (("run", ""), Phase::Loaded | Phase::Running) => {
                if self.phase == Phase::Loaded {
                    vmm.unquiesce();
                    self.phase = Phase::Running;
                }
                if !with_vsock(&vmm, |vsock| Ok(vsock.guest_handled_reset()))? {
                    return Err(io::Error::other("the guest does not take connections yet"));
                }
                stream.get_mut().write_all(b"OK\n")?;
            }
            _ => return Err(io::Error::other(format!("unexpected command {command:?}"))),
        }
        Ok(())
    }
}

impl Subscriber for MoveInEndpoint {
    fn interest_list(&self) -> Vec<EpollEvent> {
        vec![EpollEvent::new(
            EventSet::IN,
            self.listener.as_raw_fd() as u64,
        )]
    }

    fn process(&mut self, _: &EpollEvent, _: &mut EventManager) {
        let stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) => {
                if error.kind() != io::ErrorKind::WouldBlock {
                    error!("move socket accept failed: {error}");
                }
                return;
            }
        };
        let reply = stream.try_clone();
        if let Err(error) = self.serve(stream) {
            report(reply, &error);
        }
    }
}
