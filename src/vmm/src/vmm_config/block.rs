use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};

use devices::virtio::{
    block::{ImageType, SyncMode},
    Block, CacheType,
};

#[derive(Debug)]
pub enum BlockConfigError {
    /// Failed to create the block device.
    CreateBlockDevice(std::io::Error),
}

impl fmt::Display for BlockConfigError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use self::BlockConfigError::*;
        match *self {
            CreateBlockDevice(ref e) => write!(f, "Cannot create block device: {e:?}"),
        }
    }
}

type Result<T> = std::result::Result<T, BlockConfigError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockDeviceConfig {
    pub block_id: String,
    pub cache_type: CacheType,
    pub disk_image_path: String,
    pub disk_image_format: ImageType,
    pub is_disk_read_only: bool,
    pub direct_io: bool,
    pub sync_mode: SyncMode,
}

/// A block device, in the order that attaches it and so names it in the guest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlockConfig {
    Disk(BlockDeviceConfig),
    /// An empty slot a disk is bound to after boot (see `Block::new_slot`).
    #[cfg(target_os = "linux")]
    Slot {
        block_id: String,
        logical_block_size: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockRootConfig {
    pub device: String,
    pub fstype: Option<String>,
    pub options: Option<String>,
}

#[derive(Default)]
pub struct BlockBuilder {
    pub list: VecDeque<Arc<Mutex<Block>>>,
}

impl BlockBuilder {
    pub fn new() -> Self {
        Self {
            list: VecDeque::<Arc<Mutex<Block>>>::new(),
        }
    }

    pub fn insert(&mut self, config: BlockConfig) -> Result<()> {
        let block = match config {
            BlockConfig::Disk(config) => Self::create_block(config)?,
            #[cfg(target_os = "linux")]
            BlockConfig::Slot {
                block_id,
                logical_block_size,
            } => Block::new_slot(block_id, logical_block_size)
                .map_err(BlockConfigError::CreateBlockDevice)?,
        };
        self.list.push_back(Arc::new(Mutex::new(block)));
        Ok(())
    }

    pub fn create_block(config: BlockDeviceConfig) -> Result<Block> {
        devices::virtio::Block::new(
            config.block_id,
            None,
            config.cache_type,
            config.disk_image_path,
            config.disk_image_format,
            config.is_disk_read_only,
            config.direct_io,
            config.sync_mode,
        )
        .map_err(BlockConfigError::CreateBlockDevice)
    }
}
