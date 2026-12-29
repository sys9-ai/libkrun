// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::cmp;
use std::convert::From;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
#[cfg(target_os = "macos")]
use std::os::macos::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::{fd::AsRawFd, linux::fs::MetadataExt};
use std::path::PathBuf;
use std::result;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

#[cfg(target_os = "linux")]
use imago::null::Null;
use imago::{
    file::File as ImagoFile, qcow2::Qcow2, raw::Raw, vmdk::Vmdk, DynStorage, FormatDriverBuilder,
    PermissiveImplicitOpenGate, Storage, StorageOpenOptions, SyncFormatAccess,
};
use log::{error, warn};
use virtio_bindings::{
    virtio_blk::*, virtio_config::VIRTIO_F_VERSION_1, virtio_ring::VIRTIO_RING_F_EVENT_IDX,
};
use vm_memory::{ByteValued, GuestMemoryMmap};

use super::worker::BlockWorker;
use super::{
    super::{ActivateResult, DeviceQueue, DeviceState, QueueConfig, VirtioDevice, TYPE_BLOCK},
    Error, NUM_QUEUES, QUEUE_CONFIG, SECTOR_SHIFT, SECTOR_SIZE,
};

use crate::virtio::{
    block::{ImageType, SyncMode},
    worker_thread::HOLD_LIMIT,
    ActivateError, InterruptTransport,
};

/// Configuration options for disk caching.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CacheType {
    /// Flushing mechanic will be advertised to the guest driver, but
    /// the operation will be a noop.
    #[default]
    Unsafe,
    /// Flushing mechanic will be advertised to the guest driver and
    /// flush requests coming from the guest will be performed using
    /// `fsync`.
    Writeback,
}

impl CacheType {
    /// Picks the appropriate cache type based on disk image or device path.
    /// Special files like `/dev/rdisk*` on macOS do not support flush/sync.
    pub fn auto(_path: &str) -> CacheType {
        #[cfg(target_os = "macos")]
        if _path.starts_with("/dev/rdisk") {
            return CacheType::Unsafe;
        }
        CacheType::Writeback
    }
}

#[cfg(target_os = "linux")]
pub(super) struct RawBlock {
    file: File,
    sectors_per_block: u64,
}

#[cfg(target_os = "linux")]
impl RawBlock {
    /// Discards through a new description of `file`'s device, opened with
    /// `open`. A dup would share f_wb_err: an advisory trim must not consume
    /// a guest flush error.
    fn reopen(file: &File, open: &OpenOptions) -> io::Result<Self> {
        // Reopen the pinned inode, including its access mode.
        Self::new(open.open(format!("/proc/self/fd/{}", file.as_raw_fd()))?)
    }

    /// Discards through `file` itself. See [`Block::bind`] for when sharing
    /// its description with the guest's requests is sound.
    fn new(file: File) -> io::Result<Self> {
        nix::ioctl_read_bad!(blksszget, libc::BLKSSZGET, libc::c_int);
        let mut bytes = 0;
        // SAFETY: BLKSSZGET writes one integer on a live block device.
        unsafe { blksszget(file.as_raw_fd(), &mut bytes) }?;
        let bytes = u64::try_from(bytes).unwrap_or(0);
        if bytes < SECTOR_SIZE || !bytes.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid logical block size",
            ));
        }
        Ok(Self {
            file,
            sectors_per_block: bytes / SECTOR_SIZE,
        })
    }

    fn logical_block_bytes(&self) -> u64 {
        self.sectors_per_block * SECTOR_SIZE
    }

    fn discard(&self, start: u64, end: u64) -> io::Result<()> {
        // A hint may omit a partial logical block, but must never include bytes
        // outside the guest's range. The caller bounded both ends by capacity.
        let first = start.next_multiple_of(self.sectors_per_block);
        let last = end / self.sectors_per_block * self.sectors_per_block;
        if first >= last {
            return Ok(());
        }
        let range = [first * SECTOR_SIZE, (last - first) * SECTOR_SIZE];
        nix::ioctl_write_ptr_bad!(blkdiscard, 0x1277, [u64; 2]);
        // SAFETY: BLKDISCARD reads the two native u64 values in range.
        let trim = || unsafe { blkdiscard(self.file.as_raw_fd(), &range) };
        let mut result = trim();
        if result == Err(nix::errno::Errno::EBUSY) {
            // BoxLite holds its exclusive claim on a separate description.
            // Linux cannot invalidate dirty buffered writes under that claim.
            self.file.sync_all()?;
            result = trim();
        }
        match result {
            // A pinned range or a device without discard may retain the bytes.
            Ok(_) | Err(nix::errno::Errno::EBUSY | nix::errno::Errno::EOPNOTSUPP) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

type Image = SyncFormatAccess<Box<dyn DynStorage>>;

/// Opens the image `format` over `storage`.
fn open_image(
    storage: Box<dyn DynStorage>,
    format: &ImageType,
    writable: bool,
) -> io::Result<Image> {
    match format {
        ImageType::Qcow2 => {
            let mut qcow2 =
                Qcow2::<Box<dyn DynStorage>, Arc<imago::FormatAccess<_>>>::open_image_sync(
                    storage, writable,
                )?;
            qcow2.open_implicit_dependencies_sync()?;
            SyncFormatAccess::new(qcow2)
        }
        ImageType::Raw => SyncFormatAccess::new(Raw::<Box<dyn DynStorage>>::open_image_sync(
            storage, writable,
        )?),
        ImageType::Vmdk => {
            let vmdk = Vmdk::<Box<dyn DynStorage>, Arc<imago::FormatAccess<_>>>::builder(storage)
                .open_sync(PermissiveImplicitOpenGate::default())?;
            SyncFormatAccess::new(vmdk)
        }
    }
}

/// What a block device serves, and the properties the guest reads from it.
struct Backing {
    image: Image,
    image_id: Vec<u8>,
    #[cfg(target_os = "linux")]
    raw_block: Option<Arc<RawBlock>>,
    /// The guest's discard granularity, in bytes.
    discard_alignment: usize,
}

/// The data segments of one request, and the bytes of each. Linux honors both,
/// so a request carries at most MAX_REQUEST_BYTES (4 MiB, above the guest's
/// default largest request of 1280 KiB); the worker rejects a larger one
/// before allocating its bounce buffer.
///
/// Without indirect descriptors each segment takes a ring entry, so few large
/// segments keep many requests in the 256-entry ring: a contiguous 1280 KiB
/// read takes 7 entries, and even a request of scattered pages at most 18,
/// leaving room for about as many requests as the worker serves at once.
/// size_max stays at least the largest guest page (64 KiB), which older
/// kernels raise a smaller size_max to.
const SEG_MAX: u32 = 16;
const SIZE_MAX: u32 = 256 << 10;
pub(super) const MAX_REQUEST_BYTES: usize = SEG_MAX as usize * SIZE_MAX as usize;

/// Helper object for setting up all `Block` fields derived from its backing file.
pub(crate) struct DiskProperties {
    #[cfg(target_os = "linux")]
    raw_block: Option<Arc<RawBlock>>,
    cache_type: CacheType,
    file: Arc<RwLock<Image>>,
    nsectors: u64,
    image_id: Vec<u8>,
}

impl DiskProperties {
    pub(super) fn new(
        disk_image: Arc<RwLock<Image>>,
        disk_image_id: Vec<u8>,
        cache_type: CacheType,
        #[cfg(target_os = "linux")] raw_block: Option<Arc<RawBlock>>,
    ) -> io::Result<Self> {
        let disk_size = disk_image
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .size();

        // We only support disk size, which uses the first two words of the configuration space.
        // If the image is not a multiple of the sector size, the tail bits are not exposed.
        if !disk_size.is_multiple_of(SECTOR_SIZE) {
            warn!(
                "Disk size {disk_size} is not a multiple of sector size {SECTOR_SIZE}; \
                 the remainder will not be visible to the guest."
            );
        }

        Ok(Self {
            #[cfg(target_os = "linux")]
            raw_block,
            cache_type,
            nsectors: disk_size >> SECTOR_SHIFT,
            image_id: disk_image_id,
            file: disk_image,
        })
    }

    /// The image for a request. imago serves concurrent requests, so the I/O
    /// threads share it. A panic in one request leaves the image usable, so a
    /// poisoned lock is not an error.
    pub(crate) fn image(&self) -> RwLockReadGuard<'_, Image> {
        self.file.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The image alone, for a discard. A discard can invalidate the data
    /// mappings of concurrent requests (hence imago's `&mut self`), and must
    /// not land inside an unaligned write's read-modify-write, which would
    /// bring the discarded bytes back.
    pub(crate) fn image_mut(&self) -> RwLockWriteGuard<'_, Image> {
        self.file.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn discard(&self, sector: u64, sectors: u32) -> io::Result<()> {
        let count = u64::from(sectors);
        if sector > self.nsectors || count > self.nsectors - sector {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if count == 0 {
            return Ok(());
        }
        let mut image = self.image_mut();
        #[cfg(target_os = "linux")]
        if let Some(raw) = &self.raw_block {
            return raw.discard(sector, sector + count);
        }
        image.discard_to_any(sector * SECTOR_SIZE, count * SECTOR_SIZE)
    }

    pub fn nsectors(&self) -> u64 {
        self.nsectors
    }

    pub fn image_id(&self) -> &[u8] {
        &self.image_id
    }

    fn build_device_id(disk_file: &File) -> result::Result<String, Error> {
        let blk_metadata = disk_file.metadata().map_err(Error::GetFileMetadata)?;
        // This is how kvmtool does it.
        let device_id = format!(
            "{}{}{}",
            blk_metadata.st_dev(),
            blk_metadata.st_rdev(),
            blk_metadata.st_ino()
        );
        Ok(device_id)
    }

    fn build_disk_image_id(disk_file: &File) -> Vec<u8> {
        let mut default_id = vec![0; VIRTIO_BLK_ID_BYTES as usize];
        match Self::build_device_id(disk_file) {
            Err(_) => {
                warn!("Could not generate device id. We'll use a default.");
            }
            Ok(m) => {
                // The kernel only knows to read a maximum of VIRTIO_BLK_ID_BYTES.
                // This will also zero out any leftover bytes.
                let disk_id = m.as_bytes();
                let bytes_to_copy = cmp::min(disk_id.len(), VIRTIO_BLK_ID_BYTES as usize);
                default_id[..bytes_to_copy].clone_from_slice(&disk_id[..bytes_to_copy])
            }
        }
        default_id
    }

    pub fn cache_type(&self) -> CacheType {
        self.cache_type
    }
}

impl Drop for DiskProperties {
    fn drop(&mut self) {
        match self.cache_type {
            CacheType::Writeback => {
                // flush() first to force any cached data out.
                if self.image().flush().is_err() {
                    error!("Failed to flush block data on drop.");
                }
                // Sync data out to physical media on host.
                if self.image().sync().is_err() {
                    error!("Failed to sync block data on drop.")
                }
            }
            CacheType::Unsafe => {
                // This is a noop.
            }
        };
    }
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct VirtioBlkGeometry {
    cylinders: u16,
    heads: u8,
    sectors: u8,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct VirtioBlkTopology {
    physical_block_exp: u8,
    alignment_offset: u8,
    min_io_size: u16,
    opt_io_size: u32,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct VirtioBlkConfig {
    capacity: u64,
    size_max: u32,
    seg_max: u32,
    geometry: VirtioBlkGeometry,
    blk_size: u32,
    topology: VirtioBlkTopology,
    writeback: u8,
    unused0: u8,
    num_queues: u16,
    max_discard_sectors: u32,
    max_discard_seg: u32,
    discard_sector_alignment: u32,
    max_write_zeroes_sectors: u32,
    max_write_zeroes_seg: u32,
    write_zeroes_may_unmap: u8,
}

// Safe because it only has data and has no implicit padding.
unsafe impl ByteValued for VirtioBlkConfig {}

#[derive(Clone)]
struct OpenedImage {
    path: String,
    format: ImageType,
    read_only: bool,
    direct_io: bool,
    sync_mode: SyncMode,
}

/// Virtio device for exposing block level read/write operations on a host file.
pub struct Block {
    // Host file and properties.
    disk: Option<DiskProperties>,
    #[cfg(target_os = "linux")]
    raw_block: Option<Arc<RawBlock>>,
    cache_type: CacheType,
    disk_image: Arc<RwLock<Image>>,
    disk_image_id: Vec<u8>,
    /// How [`Block::new`] opened the image, for [`Block::reopen`].
    opened: Option<OpenedImage>,
    /// No disk is bound yet (see [`Block::new_slot`]).
    is_empty_slot: bool,
    /// Takes the place of `disk` when the guest resets the device (see
    /// [`Block::bind_at_reset`]).
    #[cfg(target_os = "linux")]
    after_reset: Option<DiskProperties>,
    worker: Option<BlockWorker>,
    /// The device goes on from another host's state, once resumed.
    restoring: bool,

    // Virtio fields.
    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,
    config: VirtioBlkConfig,

    // Transport related fields.
    pub(crate) device_state: DeviceState,

    // Implementation specific fields.
    pub(crate) id: String,
    pub(crate) partuuid: Option<String>,
}

impl Block {
    /// Create a new virtio block device that operates on the given file.
    ///
    /// The given file must be seekable and sizable.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        partuuid: Option<String>,
        cache_type: CacheType,
        disk_image_path: String,
        disk_image_format: ImageType,
        is_disk_read_only: bool,
        direct_io: bool,
        sync_mode: SyncMode,
    ) -> io::Result<Block> {
        let opened = OpenedImage {
            path: disk_image_path.clone(),
            format: disk_image_format.clone(),
            read_only: is_disk_read_only,
            direct_io,
            sync_mode: sync_mode.clone(),
        };
        let mut open = OpenOptions::new();
        open.read(true).write(!is_disk_read_only);
        #[cfg(target_os = "linux")]
        if direct_io {
            open.custom_flags(libc::O_DIRECT);
        }
        let disk_image = open.open(PathBuf::from(&disk_image_path))?;

        let disk_image_id = DiskProperties::build_disk_image_id(&disk_image);

        let file_opts = StorageOpenOptions::new()
            .write(!is_disk_read_only)
            .filename(disk_image_path)
            .direct(direct_io);

        #[cfg(target_os = "macos")]
        let file_opts = file_opts.relaxed_sync(sync_mode == SyncMode::Relaxed);
        #[cfg(target_os = "linux")]
        let raw_block = if disk_image_format == ImageType::Raw
            && disk_image.metadata()?.file_type().is_block_device()
        {
            Some(Arc::new(RawBlock::reopen(&disk_image, &open)?))
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let file = ImagoFile::from_open_file(disk_image, file_opts)?;
        #[cfg(not(target_os = "linux"))]
        let file = ImagoFile::open_sync(file_opts)?;
        let discard_alignment = file.discard_align();
        #[cfg(target_os = "linux")]
        let discard_alignment = raw_block
            .as_ref()
            .map_or(discard_alignment, |raw| raw.logical_block_bytes() as usize);

        let backing = Backing {
            image: open_image(Box::new(file), &disk_image_format, !is_disk_read_only)?,
            image_id: disk_image_id,
            #[cfg(target_os = "linux")]
            raw_block,
            discard_alignment,
        };
        let mut block = Self::serving(
            id,
            partuuid,
            cache_type,
            backing,
            is_disk_read_only,
            sync_mode,
        )?;
        block.opened = Some(opened);
        Ok(block)
    }

    /// Open the image file again: its content was replaced since the VM was
    /// built, and formats such as qcow2 keep metadata in memory. The guest
    /// must not have activated the device.
    pub fn reopen(&mut self) -> io::Result<()> {
        if self.is_activated() {
            return Err(io::Error::other("cannot reopen an active block device"));
        }
        let opened = self
            .opened
            .clone()
            .ok_or_else(|| io::Error::other("block device has no image file"))?;
        *self = Self::new(
            self.id.clone(),
            self.partuuid.clone(),
            self.cache_type,
            opened.path,
            opened.format,
            opened.read_only,
            opened.direct_io,
            opened.sync_mode,
        )?;
        Ok(())
    }

    /// Create an empty slot that a writable raw Linux block device is bound
    /// to after boot, with [`Block::bind`].
    ///
    /// The guest driver reads a device's features and queue limits once, when
    /// it probes the device at boot, but rereads its capacity on a config
    /// change interrupt. The slot therefore advertises what such a device
    /// added with direct I/O and full sync advertises, including the discard
    /// granularity of `logical_block_size`, except that its capacity is zero.
    /// Until a disk is bound, the guest can address no sector: every read and
    /// write fails with VIRTIO_BLK_S_IOERR.
    #[cfg(target_os = "linux")]
    pub fn new_slot(id: String, logical_block_size: u32) -> io::Result<Block> {
        if u64::from(logical_block_size) < SECTOR_SIZE || !logical_block_size.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid logical block size",
            ));
        }
        let backing = Backing {
            image: open_image(Box::new(Null::new(0)), &ImageType::Raw, true)?,
            image_id: vec![0; VIRTIO_BLK_ID_BYTES as usize],
            raw_block: None,
            discard_alignment: logical_block_size as usize,
        };
        let mut slot = Self::serving(
            id,
            None,
            CacheType::Writeback,
            backing,
            false,
            SyncMode::Full,
        )?;
        slot.is_empty_slot = true;
        Ok(slot)
    }

    fn serving(
        id: String,
        partuuid: Option<String>,
        cache_type: CacheType,
        backing: Backing,
        is_disk_read_only: bool,
        sync_mode: SyncMode,
    ) -> io::Result<Block> {
        let disk_image = Arc::new(RwLock::new(backing.image));

        let disk_properties = DiskProperties::new(
            disk_image.clone(),
            backing.image_id.clone(),
            cache_type,
            #[cfg(target_os = "linux")]
            backing.raw_block.clone(),
        )?;

        let mut avail_features = (1u64 << VIRTIO_F_VERSION_1)
            | (1u64 << VIRTIO_BLK_F_SIZE_MAX)
            | (1u64 << VIRTIO_BLK_F_SEG_MAX)
            | (1u64 << VIRTIO_BLK_F_DISCARD)
            | (1u64 << VIRTIO_BLK_F_WRITE_ZEROES)
            | (1u64 << VIRTIO_RING_F_EVENT_IDX);

        if sync_mode != SyncMode::None {
            avail_features |= 1u64 << VIRTIO_BLK_F_FLUSH;
        }

        if is_disk_read_only {
            avail_features |= 1u64 << VIRTIO_BLK_F_RO;
        };

        let config = VirtioBlkConfig {
            capacity: disk_properties.nsectors(),
            size_max: SIZE_MAX,
            seg_max: SEG_MAX,
            max_discard_sectors: u32::MAX,
            max_discard_seg: 1,
            discard_sector_alignment: (backing.discard_alignment as u64 / SECTOR_SIZE) as u32,
            max_write_zeroes_sectors: u32::MAX,
            max_write_zeroes_seg: 1,
            write_zeroes_may_unmap: 1,
            ..Default::default()
        };

        Ok(Block {
            id,
            partuuid,
            config,
            disk: Some(disk_properties),
            #[cfg(target_os = "linux")]
            raw_block: backing.raw_block,
            cache_type,
            disk_image,
            disk_image_id: backing.image_id,
            opened: None,
            is_empty_slot: false,
            #[cfg(target_os = "linux")]
            after_reset: None,
            avail_features,
            acked_features: 0u64,
            device_state: DeviceState::Inactive,
            worker: None,
            restoring: false,
        })
    }

    /// Serve `disk` from this empty slot, and return its capacity in sectors.
    /// The caller then signals a config change so the guest reads it.
    ///
    /// `disk` is a raw image file or a Linux block device, open read-write with
    /// O_DIRECT like a disk added with direct I/O. For a block device it must hold
    /// the exclusive claim (O_EXCL): the VMM cannot open the device itself, and
    /// the claim must last while the guest can write, so the device keeps
    /// this description until the VMM exits. Discards share it. Because it
    /// holds the claim, BLKDISCARD drops the device's page cache itself
    /// instead of failing with EBUSY, so a discard never syncs and cannot
    /// consume a writeback error owed to a guest flush.
    ///
    /// The guest has already set up its queue from the slot, so a disk whose
    /// discard granularity differs is refused. A refused disk leaves the slot
    /// empty.
    #[cfg(target_os = "linux")]
    pub fn bind(&mut self, disk: File) -> io::Result<u64> {
        let disk = self.open_for_slot(disk)?;

        // Swap the backing while no request is in flight. Before activation,
        // and after a reset, there is no worker and activation serves `disk`.
        if let Err(error) = self.quiesce() {
            self.resume()?;
            return Err(error);
        }
        self.install(disk);
        self.resume()?;
        Ok(self.config.capacity)
    }

    /// Serve `disk` from this empty slot once the guest has reset the device.
    ///
    /// It is for a guest that moves in while it has another disk mounted from
    /// this device, one that stayed on its old host. The guest must never take
    /// the content of the new disk for that of the old one. A driver resets a
    /// device before it uses it afresh, and nothing that knew the old disk
    /// survives that. Until then every request fails with VIRTIO_BLK_S_IOERR.
    /// The guest sees the capacity all along, so both disks have the same.
    #[cfg(target_os = "linux")]
    pub fn bind_at_reset(&mut self, disk: File) -> io::Result<u64> {
        let disk = self.open_for_slot(disk)?;
        self.config.capacity = disk.nsectors();
        self.after_reset = Some(disk);
        self.is_empty_slot = false;
        Ok(self.config.capacity)
    }

    /// Opens a raw disk for this empty slot. The guest set up its queue from
    /// the slot's limits, so a block device with others is refused.
    #[cfg(target_os = "linux")]
    fn open_for_slot(&self, disk: File) -> io::Result<DiskProperties> {
        if !self.is_empty_slot {
            return Err(io::Error::other(format!(
                "block device {} is not an empty slot",
                self.id
            )));
        }
        // SAFETY: F_GETFL only reads the status flags of a live descriptor.
        let flags = unsafe { libc::fcntl(disk.as_raw_fd(), libc::F_GETFL) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_ACCMODE != libc::O_RDWR || flags & libc::O_DIRECT == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a bound disk must be open read-write with O_DIRECT",
            ));
        }
        let raw_block = if disk.metadata()?.file_type().is_block_device() {
            let raw_block = RawBlock::new(disk.try_clone()?)?;
            let discard_alignment = raw_block.logical_block_bytes();
            let slot_alignment = u64::from(self.config.discard_sector_alignment) * SECTOR_SIZE;
            if discard_alignment != slot_alignment {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "disk logical block size {discard_alignment} differs from slot {} ({slot_alignment})",
                        self.id
                    ),
                ));
            }
            Some(Arc::new(raw_block))
        } else {
            None
        };
        let image_id = DiskProperties::build_disk_image_id(&disk);
        let file_opts = StorageOpenOptions::new()
            .write(true)
            .filename(self.id.clone())
            .direct(true);
        let image = open_image(
            Box::new(ImagoFile::from_open_file(disk, file_opts)?),
            &ImageType::Raw,
            true,
        )?;
        let disk = DiskProperties::new(
            Arc::new(RwLock::new(image)),
            image_id,
            self.cache_type,
            raw_block,
        )?;
        if disk.nsectors() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a bound disk must not be empty",
            ));
        }
        Ok(disk)
    }

    #[cfg(target_os = "linux")]
    fn install(&mut self, disk: DiskProperties) {
        self.config.capacity = disk.nsectors();
        self.disk_image = Arc::clone(&disk.file);
        self.disk_image_id = disk.image_id.clone();
        self.raw_block = disk.raw_block.clone();
        self.is_empty_slot = false;
        match &self.worker {
            Some(worker) => worker.replace_disk(disk),
            None => self.disk = Some(disk),
        }
    }

    /// Provides the ID of this block device.
    pub fn id(&self) -> &String {
        &self.id
    }

    /// Provides the PARTUUID of this block device.
    pub fn partuuid(&self) -> Option<&String> {
        self.partuuid.as_ref()
    }

    /// Specifies if this block device is read only.
    pub fn is_read_only(&self) -> bool {
        self.avail_features & (1u64 << VIRTIO_BLK_F_RO) != 0
    }
}

impl VirtioDevice for Block {
    fn quiesce(&mut self) -> io::Result<()> {
        if let Some(worker) = &self.worker {
            worker.hold(HOLD_LIMIT)?;
        }
        let disk = self
            .disk_image
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        // Metadata that an image format keeps in memory goes to the file, where
        // others can read it. Making the disk durable is the caller's to decide:
        // it can take as long as the storage behind the disk.
        disk.flush()
    }

    fn capture_state(
        &self,
        _directory: &std::path::Path,
    ) -> io::Result<crate::virtio::DeviceSnapshot> {
        let worker = self
            .worker
            .as_ref()
            .ok_or_else(|| io::Error::other("the block device is inactive"))?;
        let mut payload = self.config.as_slice().to_vec();
        payload.extend_from_slice(&self.disk_image_id);
        Ok(crate::virtio::DeviceSnapshot {
            queues: vec![worker.capture_queue()?],
            payload,
        })
    }

    fn restore_state(&mut self, payload: &[u8], _directory: &std::path::Path) -> io::Result<()> {
        let config = self.config.as_slice();
        if payload.len() != config.len() + VIRTIO_BLK_ID_BYTES as usize
            || &payload[..config.len()] != config
        {
            return Err(io::Error::other("checkpoint block geometry differs"));
        }
        self.disk_image_id = payload[config.len()..].to_vec();
        if let Some(disk) = &mut self.disk {
            disk.image_id = self.disk_image_id.clone();
        }
        self.restoring = true;
        Ok(())
    }

    fn resume(&mut self) -> io::Result<()> {
        if let Some(worker) = &self.worker {
            worker.release();
        }
        Ok(())
    }

    fn device_type(&self) -> u32 {
        TYPE_BLOCK
    }

    fn device_name(&self) -> &str {
        "block"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &QUEUE_CONFIG
    }

    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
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

    fn write_config(&mut self, _offset: u64, _data: &[u8]) {
        error!("Guest attempted to write config");
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if self.worker.is_some() {
            panic!("virtio_blk: worker already exists");
        }

        let [blk_q]: [_; NUM_QUEUES] = queues.try_into().map_err(|_| {
            error!("Cannot perform activate. Expected {} queue(s)", NUM_QUEUES);
            ActivateError::BadActivate
        })?;

        let disk = match self.disk.take() {
            Some(d) => d,
            None => DiskProperties::new(
                Arc::clone(&self.disk_image),
                self.disk_image_id.clone(),
                self.cache_type,
                #[cfg(target_os = "linux")]
                self.raw_block.clone(),
            )
            .map_err(|_| ActivateError::BadActivate)?,
        };

        let held = std::mem::take(&mut self.restoring);
        let worker = BlockWorker::start(blk_q, interrupt.clone(), mem.clone(), disk, held);
        self.worker = Some(worker.map_err(|e| {
            error!("Cannot start the virtio-blk worker: {e}");
            ActivateError::BadActivate
        })?);

        self.device_state = DeviceState::Activated(mem, interrupt);
        Ok(())
    }

    fn reset(&mut self) -> bool {
        if let Some(worker) = self.worker.take() {
            if let Err(e) = worker.stop() {
                error!("error waiting for worker thread: {e:?}");
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(disk) = self.after_reset.take() {
            self.install(disk);
        }
        self.device_state = DeviceState::Inactive;
        true
    }
}

#[cfg(test)]
mod discard_tests {
    use super::*;
    use std::os::unix::fs::FileExt;
    use utils::tempfile::TempFile;

    fn discard_tail(path: &std::path::Path) {
        let block = Block::new(
            "scratch".into(),
            None,
            CacheType::Writeback,
            path.to_str().unwrap().into(),
            ImageType::Raw,
            false,
            false,
            SyncMode::None,
        )
        .unwrap();
        let disk = block.disk.as_ref().unwrap();
        let last = disk.nsectors() - 8;
        assert!(disk.discard(last, 9).is_err());
        disk.discard(last, 8).unwrap();
    }

    #[test]
    fn raw_image_tail_discard_preserves_capacity() {
        let image = TempFile::new().unwrap();
        let file = image.as_file();
        file.set_len(2 << 20).unwrap();
        file.write_all_at(&[9; 4096], (2 << 20) - 4096).unwrap();
        discard_tail(image.as_path());
        assert_eq!(file.metadata().unwrap().len(), 2 << 20);
        let mut data = [1; 4096];
        file.read_exact_at(&mut data, (2 << 20) - 4096).unwrap();
        assert_eq!(data, [0; 4096]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "creates a fresh loop device on a privileged Linux test host"]
    fn raw_block_tail_discard_reaches_device() {
        use std::process::Command;
        let image = TempFile::new().unwrap();
        let file = image.as_file();
        file.set_len(2 << 20).unwrap();
        file.write_all_at(&[7; 4096], 0).unwrap();
        file.write_all_at(&[9; 4096], (2 << 20) - 4096).unwrap();
        let bind = Command::new("losetup")
            .args(["--find", "--show", "--sector-size", "4096"])
            .arg(image.as_path())
            .output()
            .unwrap();
        assert!(bind.status.success());
        struct Loop(String);
        impl Drop for Loop {
            fn drop(&mut self) {
                let _ = Command::new("losetup").args(["-d", &self.0]).status();
            }
        }
        let device = Loop(String::from_utf8(bind.stdout).unwrap().trim().into());
        let claim = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_EXCL)
            .open(&device.0)
            .unwrap();
        // A dup shares both the file offset and writeback-error cursor. An
        // advisory discard must observe failures independently of guest fsync.
        use std::io::{Seek, SeekFrom};
        let mut data_fd = File::options()
            .read(true)
            .write(true)
            .open(&device.0)
            .unwrap();
        let mut discard_fd =
            RawBlock::reopen(&data_fd, File::options().read(true).write(true)).unwrap();
        data_fd.seek(SeekFrom::Start(4096)).unwrap();
        assert_eq!(discard_fd.file.stream_position().unwrap(), 0);
        // Preserve the two partial ends and trim the middle block, even before
        // the guest flushes its buffered writes on the separately claimed disk.
        claim.write_all_at(&[3; 12288], 4096).unwrap();
        let block = Block::new(
            "scratch".into(),
            None,
            CacheType::Writeback,
            device.0.clone(),
            ImageType::Raw,
            false,
            false,
            SyncMode::None,
        )
        .unwrap();
        block.disk.as_ref().unwrap().discard(9, 16).unwrap();
        let mut observed = [0; 12288];
        claim.read_exact_at(&mut observed, 4096).unwrap();
        assert_eq!(observed[..4096], [3; 4096]);
        assert_eq!(observed[4096..8192], [0; 4096]);
        assert_eq!(observed[8192..], [3; 4096]);
        discard_tail(std::path::Path::new(&device.0));
        let mut data = [1; 4096];
        file.read_exact_at(&mut data, 0).unwrap();
        assert_eq!(data, [7; 4096]);
        file.read_exact_at(&mut data, (2 << 20) - 4096).unwrap();
        assert_eq!(data, [0; 4096]);
        assert_eq!(file.metadata().unwrap().len(), 2 << 20);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod slot_tests {
    use super::*;
    use crate::legacy::DummyIrqChip;
    use crate::virtio::queue::tests::VirtQueue;
    use crate::virtio::queue::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use std::os::unix::fs::FileExt;
    use std::process::Command;
    use std::time::{Duration, Instant};
    use utils::eventfd::EventFd;
    use utils::tempfile::TempFile;
    use vm_memory::{Bytes, GuestAddress};

    #[test]
    fn slot_advertises_a_writable_full_sync_disk_without_capacity() {
        let image = TempFile::new().unwrap();
        image.as_file().set_len(1 << 20).unwrap();
        let disk = Block::new(
            "disk".into(),
            None,
            CacheType::Writeback,
            image.as_path().to_str().unwrap().into(),
            ImageType::Raw,
            false,
            false,
            SyncMode::Full,
        )
        .unwrap();
        let slot = Block::new_slot("slot".into(), 4096).unwrap();
        assert_eq!(slot.avail_features, disk.avail_features);
        assert_eq!({ slot.config.capacity }, 0);
        assert_eq!({ slot.config.discard_sector_alignment }, 8);
    }

    #[test]
    fn a_refused_disk_leaves_the_slot_empty() {
        let mut slot = Block::new_slot("slot".into(), 4096).unwrap();
        let file = TempFile::new().unwrap();
        for _ in 0..2 {
            let buffered = File::options()
                .read(true)
                .write(true)
                .open(file.as_path())
                .unwrap();
            let error = slot.bind(buffered).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        }
        assert_eq!({ slot.config.capacity }, 0);
    }

    /// A loop device over a 2 MiB image whose first block holds `7`s.
    struct Loop {
        path: String,
        _image: TempFile,
    }

    impl Loop {
        fn new(sector_size: u32) -> Self {
            let image = TempFile::new().unwrap();
            image.as_file().set_len(2 << 20).unwrap();
            image.as_file().write_all_at(&[7; 4096], 0).unwrap();
            let bind = Command::new("losetup")
                .args([
                    "--find",
                    "--show",
                    "--sector-size",
                    &sector_size.to_string(),
                ])
                .arg(image.as_path())
                .output()
                .unwrap();
            assert!(bind.status.success());
            Loop {
                path: String::from_utf8(bind.stdout).unwrap().trim().into(),
                _image: image,
            }
        }

        fn open(&self, exclusive: bool) -> io::Result<File> {
            let flags = libc::O_DIRECT | if exclusive { libc::O_EXCL } else { 0 };
            File::options()
                .read(true)
                .write(true)
                .custom_flags(flags)
                .open(&self.path)
        }
    }

    impl Drop for Loop {
        fn drop(&mut self) {
            let _ = Command::new("losetup").args(["-d", &self.path]).status();
        }
    }

    /// Reads the first 4 KiB through an activated device's queue, as the
    /// guest driver does, and returns the request status and data.
    fn read_first_block(mem: &GuestMemoryMmap, queue: &VirtQueue, kick: &EventFd) -> (u8, Vec<u8>) {
        let (header, data, status) = (
            GuestAddress(0x10000),
            GuestAddress(0x11000),
            GuestAddress(0x12000),
        );
        // A request header of zeroes reads (VIRTIO_BLK_T_IN) from sector 0.
        mem.write_slice(&[0; 16], header).unwrap();
        mem.write_obj(0xffu8, status).unwrap();
        let used = queue.used.idx.get();
        let head = used * 3;
        queue.dtable[head as usize].set(header.0, 16, VIRTQ_DESC_F_NEXT, head + 1);
        queue.dtable[head as usize + 1].set(
            data.0,
            4096,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            head + 2,
        );
        queue.dtable[head as usize + 2].set(status.0, 1, VIRTQ_DESC_F_WRITE, 0);
        queue.avail.ring[used as usize].set(head);
        queue.avail.idx.set(used + 1);
        kick.write(1).unwrap();
        let start = Instant::now();
        while queue.used.idx.get() == used {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "read was not answered"
            );
            std::thread::yield_now();
        }
        let mut bytes = vec![0; 4096];
        mem.read_slice(&mut bytes, data).unwrap();
        (mem.read_obj(status).unwrap(), bytes)
    }

    /// Starts serving `queue` like a guest driver that just set it up.
    fn activate(slot: &mut Block, mem: &GuestMemoryMmap, queue: &VirtQueue, kick: &Arc<EventFd>) {
        slot.activate(
            mem.clone(),
            InterruptTransport::new(DummyIrqChip::new().into(), "slot".into()).unwrap(),
            vec![DeviceQueue::new(queue.create_queue(), kick.clone())],
        )
        .unwrap();
    }

    #[test]
    fn a_disk_bound_at_reset_stays_out_of_reach_until_then() {
        let image = TempFile::new().unwrap();
        image.as_file().set_len(2 << 20).unwrap();
        image.as_file().write_all_at(&[7; 4096], 0).unwrap();
        let disk = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_DIRECT)
            .open(image.as_path())
            .unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x100000)]).unwrap();
        let kick = Arc::new(EventFd::new(0).unwrap());

        let mut slot = Block::new_slot("slot".into(), 4096).unwrap();
        assert_eq!(slot.bind_at_reset(disk).unwrap(), (2 << 20) / 512);
        assert_eq!({ slot.config.capacity }, (2 << 20) / 512);
        let before = VirtQueue::new(GuestAddress(0), &mem, 16);
        activate(&mut slot, &mem, &before, &kick);
        for _ in 0..2 {
            let (status, _) = read_first_block(&mem, &before, &kick);
            assert_eq!(status as u32, VIRTIO_BLK_S_IOERR);
        }

        assert!(slot.reset());
        let after = VirtQueue::new(GuestAddress(0x20000), &mem, 16);
        activate(&mut slot, &mem, &after, &kick);
        let (status, data) = read_first_block(&mem, &after, &kick);
        assert_eq!(status as u32, VIRTIO_BLK_S_OK);
        assert_eq!(data, [7; 4096]);
        slot.reset();
    }

    #[test]
    #[ignore = "creates loop devices on a privileged Linux test host"]
    fn an_active_slot_serves_the_bound_disk_and_keeps_its_claim() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x100000)]).unwrap();
        let queue = VirtQueue::new(GuestAddress(0), &mem, 16);
        let kick = Arc::new(EventFd::new(0).unwrap());
        let mut slot = Block::new_slot("slot".into(), 4096).unwrap();
        activate(&mut slot, &mem, &queue, &kick);
        assert_eq!(
            read_first_block(&mem, &queue, &kick).0 as u32,
            VIRTIO_BLK_S_IOERR
        );

        let small = Loop::new(512);
        let error = slot.bind(small.open(true).unwrap()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert_eq!(
            read_first_block(&mem, &queue, &kick).0 as u32,
            VIRTIO_BLK_S_IOERR
        );

        let disk = Loop::new(4096);
        assert_eq!(
            slot.bind(disk.open(true).unwrap()).unwrap(),
            (2 << 20) / 512
        );
        let (status, data) = read_first_block(&mem, &queue, &kick);
        assert_eq!(status as u32, VIRTIO_BLK_S_OK);
        assert_eq!(data, [7; 4096]);
        let error = slot.bind(disk.open(false).unwrap()).unwrap_err();
        assert!(error.to_string().contains("not an empty slot"), "{error}");

        // Only the VMM's exit may hand the disk back to its storage backend.
        assert_eq!(
            disk.open(true).unwrap_err().raw_os_error(),
            Some(libc::EBUSY)
        );
        slot.reset();
        drop(slot);
        disk.open(true).unwrap();
    }
}
