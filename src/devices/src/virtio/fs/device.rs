#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
use std::cmp;
use std::io::Write;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use utils::eventfd::{EventFd, EFD_NONBLOCK};
#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;
use virtio_bindings::{virtio_config::VIRTIO_F_VERSION_1, virtio_ring::VIRTIO_RING_F_EVENT_IDX};
use vm_memory::{ByteValued, GuestMemoryMmap};

use super::super::{
    ActivateError, ActivateResult, DeviceQueue, DeviceState, FsError, QueueConfig, VirtioDevice,
    VirtioShmRegion,
};
use super::passthrough;
use super::worker::FsWorker;
use super::ExportTable;
use super::{defs, defs::uapi};
#[cfg(target_os = "linux")]
use crate::virtio::device::{stop_worker, STOP_LIMIT};
use crate::virtio::InterruptTransport;

#[derive(Copy, Clone)]
#[repr(C, packed)]
struct VirtioFsConfig {
    tag: [u8; 36],
    num_request_queues: u32,
}

impl Default for VirtioFsConfig {
    fn default() -> Self {
        VirtioFsConfig {
            tag: [0; 36],
            num_request_queues: 0,
        }
    }
}

unsafe impl ByteValued for VirtioFsConfig {}

/// How long the guest may trust cached entries and attributes of an exclusive
/// share without asking again. Nothing else changes such a share, so the bound
/// only limits how long a server bug could stay hidden; one day matches
/// virtiofsd's `cache=always`.
#[cfg(target_os = "linux")]
const EXCLUSIVE_CACHE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

pub struct Fs {
    avail_features: u64,
    acked_features: u64,
    device_state: DeviceState,
    config: VirtioFsConfig,
    shm_region: Option<VirtioShmRegion>,
    passthrough_cfg: passthrough::Config,
    read_only: bool,
    vcpus: u8,
    worker_thread: Option<JoinHandle<FsWorker>>,
    paused_worker: Option<FsWorker>,
    restore_payload: Option<(Vec<u8>, std::path::PathBuf)>,
    #[cfg(target_os = "linux")]
    worker_stopping: bool,
    worker_stopfd: EventFd,
    exit_code: Arc<AtomicI32>,
    #[cfg(target_os = "macos")]
    map_sender: Option<Sender<WorkerMessage>>,
}

impl Fs {
    #[cfg(target_os = "linux")]
    pub fn make_movable(&mut self) {
        self.passthrough_cfg.movable = true;
    }

    /// `vcpus` is the VM's vCPU count, which bounds how many of the share's
    /// requests are served at once.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        fs_id: String,
        shared_dir: String,
        exit_code: Arc<AtomicI32>,
        allow_root_dir_delete: bool,
        read_only: bool,
        exclusive: bool,
        writeback: bool,
        vcpus: u8,
    ) -> super::Result<Fs> {
        let avail_features = (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_RING_F_EVENT_IDX);

        let tag = fs_id.into_bytes();
        let mut config = VirtioFsConfig::default();
        config.tag[..tag.len()].copy_from_slice(tag.as_slice());
        config.num_request_queues = 1;

        #[allow(unused_mut)]
        let mut fs_cfg = passthrough::Config {
            root_dir: shared_dir,
            allow_root_dir_delete,
            ..Default::default()
        };
        // Each of these is unsafe if anything else changes the directory while
        // this VM serves it: the guest would keep trusting the owners, names,
        // missing names, attributes, directory listings and file data it
        // cached, and writeback would keep data only in guest memory. When the
        // guest is the only writer, its kernel updates these caches itself, so
        // they never go stale and every hit saves a round trip to this server.
        #[cfg(target_os = "linux")]
        if exclusive {
            fs_cfg.entry_timeout = EXCLUSIVE_CACHE_TIMEOUT;
            fs_cfg.attr_timeout = EXCLUSIVE_CACHE_TIMEOUT;
            fs_cfg.cache_policy = passthrough::CachePolicy::Always;
            fs_cfg.cache_negative_entries = true;
            fs_cfg.cache_guest_metadata = true;
            fs_cfg.writeback = writeback && !read_only;
        }
        #[cfg(target_os = "macos")]
        let _ = (exclusive, writeback);

        Ok(Fs {
            avail_features,
            acked_features: 0,
            device_state: DeviceState::Inactive,
            config,
            shm_region: None,
            passthrough_cfg: fs_cfg,
            read_only,
            vcpus,
            worker_thread: None,
            paused_worker: None,
            #[cfg(target_os = "linux")]
            worker_stopping: false,
            restore_payload: None,
            worker_stopfd: EventFd::new(EFD_NONBLOCK).map_err(FsError::EventFd)?,
            exit_code,
            #[cfg(target_os = "macos")]
            map_sender: None,
        })
    }

    pub fn id(&self) -> &str {
        defs::FS_DEV_ID
    }

    pub fn set_shm_region(&mut self, shm_region: VirtioShmRegion) {
        self.shm_region = Some(shm_region);
    }

    pub fn set_export_table(&mut self, export_table: ExportTable) -> u64 {
        static FS_UNIQUE_ID: AtomicU64 = AtomicU64::new(0);

        self.passthrough_cfg.export_fsid = FS_UNIQUE_ID.fetch_add(1, Ordering::Relaxed);
        self.passthrough_cfg.export_table = Some(export_table);

        self.passthrough_cfg.export_fsid
    }

    #[cfg(target_os = "macos")]
    pub fn set_map_sender(&mut self, map_sender: Sender<WorkerMessage>) {
        self.map_sender = Some(map_sender);
    }
}

impl VirtioDevice for Fs {
    #[cfg(target_os = "linux")]
    fn quiesce(&mut self) -> std::io::Result<()> {
        if let Some(worker) = stop_worker(
            &mut self.worker_thread,
            &mut self.worker_stopping,
            &self.worker_stopfd,
            Some(STOP_LIMIT),
        )? {
            self.paused_worker = Some(worker);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn capture_state(
        &self,
        directory: &std::path::Path,
    ) -> std::io::Result<super::super::DeviceSnapshot> {
        self.paused_worker
            .as_ref()
            .ok_or_else(|| std::io::Error::other("filesystem worker is not paused"))?
            .capture_state(directory)
    }

    #[cfg(target_os = "linux")]
    fn restore_state(
        &mut self,
        payload: &[u8],
        directory: &std::path::Path,
    ) -> std::io::Result<()> {
        self.restore_payload = Some((payload.to_vec(), directory.to_path_buf()));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn resume(&mut self) -> std::io::Result<()> {
        if self.worker_stopping {
            self.paused_worker = stop_worker(
                &mut self.worker_thread,
                &mut self.worker_stopping,
                &self.worker_stopfd,
                None,
            )?;
        }
        if let Some(worker) = self.paused_worker.take() {
            self.worker_thread = Some(worker.run());
        }
        Ok(())
    }

    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features
    }

    fn device_type(&self) -> u32 {
        uapi::VIRTIO_ID_FS
    }

    fn device_name(&self) -> &str {
        "fs"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &defs::QUEUE_CONFIG
    }

    fn read_config(&self, offset: u64, mut data: &mut [u8]) {
        let config_slice = self.config.as_slice();
        let config_len = config_slice.len() as u64;
        if offset >= config_len {
            error!("Failed to read config space");
            return;
        }
        if let Some(end) = offset.checked_add(data.len() as u64) {
            // This write can't fail, offset and end are checked against config_len.
            data.write_all(&config_slice[offset as usize..cmp::min(end, config_len) as usize])
                .unwrap();
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        warn!(
            "fs: guest driver attempted to write device config (offset={:x}, len={:x})",
            offset,
            data.len()
        );
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if self.worker_thread.is_some() {
            panic!("virtio_fs: worker thread already exists");
        }

        // Extract queues and eventfds from DeviceQueues.
        let mut worker_queues = Vec::with_capacity(queues.len());
        let mut queue_evts = Vec::with_capacity(queues.len());
        for dq in queues {
            worker_queues.push(dq.queue);
            queue_evts.push(dq.event);
        }

        let mut worker = FsWorker::new(
            worker_queues,
            queue_evts,
            interrupt.clone(),
            mem.clone(),
            self.shm_region.clone(),
            self.passthrough_cfg.clone(),
            self.read_only,
            self.vcpus,
            self.worker_stopfd.try_clone().unwrap(),
            self.exit_code.clone(),
            #[cfg(target_os = "macos")]
            self.map_sender.clone(),
        )
        .map_err(|e| {
            error!("virtio_fs: failed to create worker: {}", e);
            ActivateError::BadActivate
        })?;
        #[cfg(target_os = "linux")]
        if let Some((payload, directory)) = self.restore_payload.take() {
            worker.restore_state(&payload, &directory).map_err(|e| {
                error!("virtio_fs: checkpoint restore failed: {e}");
                ActivateError::BadActivate
            })?;
        }
        self.worker_thread = Some(worker.run());

        self.device_state = DeviceState::Activated(mem, interrupt);
        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn shm_region(&self) -> Option<&VirtioShmRegion> {
        self.shm_region.as_ref()
    }

    fn reset(&mut self) -> bool {
        if let Some(worker) = self.worker_thread.take() {
            let _ = self.worker_stopfd.write(1);
            if let Err(e) = worker.join() {
                error!("error waiting for worker thread: {e:?}");
            }
        }
        self.paused_worker = None;
        self.restore_payload = None;
        self.device_state = DeviceState::Inactive;
        true
    }
}
