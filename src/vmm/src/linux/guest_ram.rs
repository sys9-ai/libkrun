// SPDX-License-Identifier: Apache-2.0

//! Guest RAM that the host can back with transparent huge pages.
//!
//! KVM maps guest memory with huge (2 MiB on x86_64) second-level page table entries only
//! where a huge-page-aligned block of guest-physical memory is backed by one host huge page,
//! so the block's host address must be huge-page aligned too. A plain anonymous mmap is only
//! page aligned, and a host in THP "madvise" mode (the Ubuntu default) never backs it with
//! huge pages, so every guest access walks 4 KiB entries. Each guest RAM region is therefore
//! mapped at a host address congruent to its guest address modulo the huge page size and
//! advised `MADV_HUGEPAGE`, as QEMU does (`QEMU_VMALLOC_ALIGN` and `ram_block_add`).
//!
//! The host still decides: with THP "never", or a kernel without THP, guest RAM stays on small
//! pages. Free page reporting keeps returning memory, because it discards whole
//! huge-page-sized blocks by default, which frees a huge page without splitting it.
//!
//! The huge page size is derived from the base page size rather than read from
//! `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size`: the VMM may run in a sandbox without
//! `/sys` (BoxLite's does).

use std::io;
use std::ptr::null_mut;

use vm_memory::mmap::MmapRegionBuilder;
use vm_memory::{GuestAddress, GuestRegionMmap};

const PROT: i32 = libc::PROT_READ | libc::PROT_WRITE;
const FLAGS: i32 = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

/// Maps one guest RAM region of `size` bytes at `guest_addr`.
///
/// The mapping lives until the VMM process exits: vm-memory never unmaps a region it did not
/// map itself, and libkrun keeps guest memory for as long as the process runs.
pub fn map_region(guest_addr: GuestAddress, size: usize) -> io::Result<GuestRegionMmap> {
    let host_addr = mmap_congruent(guest_addr, size, pmd_size())?;
    advise_huge_pages(host_addr, size);
    // Research only (KSM scan-rate curve): let KSM merge guest RAM.
    // SAFETY: madvise only changes how the kernel backs this mapping.
    if unsafe { libc::madvise(host_addr.cast(), size, libc::MADV_MERGEABLE) } != 0 {
        warn!("madvise(MADV_MERGEABLE) failed: {}", io::Error::last_os_error());
    }
    // SAFETY: `host_addr` and `size` describe a mapping this function just created and nothing
    // else owns.
    let region = unsafe {
        MmapRegionBuilder::new(size)
            .with_mmap_prot(PROT)
            .with_mmap_flags(FLAGS)
            .with_raw_mmap_pointer(host_addr)
    }
    .build()
    .map_err(|e| io::Error::other(format!("guest RAM region at {guest_addr:?}: {e:?}")))?;
    GuestRegionMmap::new(region, guest_addr).ok_or_else(|| {
        io::Error::other(format!(
            "guest RAM region at {guest_addr:?} of {size:#x} bytes overflows the address space"
        ))
    })
}

/// Size of a PMD-mapped huge page: one page table, of 8-byte entries, maps a base page each.
/// 2 MiB with 4 KiB pages, 32 MiB with 16 KiB pages, 512 MiB with 64 KiB pages.
fn pmd_size() -> usize {
    // SAFETY: sysconf has no side effects.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    page_size * (page_size / 8)
}

/// Maps `size` bytes at a host address that equals `guest_addr` modulo `huge_page_size`: it
/// reserves one huge page more than needed, then unmaps the slack on both sides.
fn mmap_congruent(
    guest_addr: GuestAddress,
    size: usize,
    huge_page_size: usize,
) -> io::Result<*mut u8> {
    let reserved = size + huge_page_size;
    let base = mmap_anonymous(reserved)?;
    let head = (guest_addr.0 as usize).wrapping_sub(base as usize) & (huge_page_size - 1);
    let start = base.wrapping_add(head);
    munmap(base, head)?;
    munmap(start.wrapping_add(size), reserved - head - size)?;
    Ok(start)
}

fn mmap_anonymous(size: usize) -> io::Result<*mut u8> {
    // SAFETY: an anonymous mapping at a kernel-chosen address cannot alias existing memory.
    let addr = unsafe { libc::mmap(null_mut(), size, PROT, FLAGS, -1, 0) };
    if addr == libc::MAP_FAILED {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("mmap {size:#x} bytes of guest RAM: {e}"),
        ));
    }
    Ok(addr.cast())
}

fn munmap(addr: *mut u8, size: usize) -> io::Result<()> {
    if size == 0 {
        return Ok(());
    }
    // SAFETY: callers pass slack of a reservation they just mapped and never expose.
    if unsafe { libc::munmap(addr.cast(), size) } != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("munmap guest RAM slack at {addr:?}: {e}"),
        ));
    }
    Ok(())
}

/// Advice only: a process with THP disabled (`PR_SET_THP_DISABLE`) still runs, on small pages.
fn advise_huge_pages(addr: *mut u8, size: usize) {
    // SAFETY: madvise only changes how the kernel backs a mapping this module owns.
    if unsafe { libc::madvise(addr.cast(), size, libc::MADV_HUGEPAGE) } != 0 {
        warn!(
            "madvise(MADV_HUGEPAGE) on guest RAM at {addr:?}+{size:#x} failed: {}",
            io::Error::last_os_error()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::GuestMemoryRegion;

    /// VmFlags of the mapping that starts at `addr`, from /proc/self/smaps.
    fn vm_flags(addr: u64) -> String {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let start = format!("{addr:x}-");
        let mapping = smaps
            .split('\n')
            .skip_while(|line| !line.starts_with(&start));
        let flags = mapping
            .skip(1)
            .find(|line| line.starts_with("VmFlags:"))
            .unwrap();
        flags.to_string()
    }

    #[test]
    fn test_map_region_backs_unaligned_guest_ram_with_huge_pages() {
        // The kernel's own huge page size, independent of `pmd_size`.
        let huge_page_size: u64 =
            std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size")
                .unwrap()
                .trim()
                .parse()
                .unwrap();
        // Page aligned but not huge page aligned, like the RAM that follows the kernel.
        let guest_addr = GuestAddress(0x2345000);
        let size = 4 * huge_page_size as usize;

        let region = map_region(guest_addr, size).unwrap();

        let host_addr = region.as_ptr() as u64;
        assert_eq!(region.len(), size as u64);
        assert_eq!(
            host_addr.wrapping_sub(guest_addr.0) % huge_page_size,
            0,
            "host {host_addr:#x} and guest {:#x} differ within a huge page",
            guest_addr.0
        );
        let flags = vm_flags(host_addr);
        assert!(flags.split_whitespace().any(|flag| flag == "hg"), "{flags}");
    }
}
