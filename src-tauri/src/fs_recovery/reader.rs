//! Cross-platform block device and disk-image read abstraction.
//!
//! All recovery and imaging engines operate through [`BlockSource`] so they run identically
//! against `.img`/`.dd` files, in-memory test buffers, Windows `\\.\PhysicalDriveN` / `\\.\X:`,
//! and Unix `/dev/...` block devices.

use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};

pub trait BlockSource: Send {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn sector_size(&self) -> u32;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String>;

    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.read_at(offset.saturating_add(done as u64), &mut buf[done..])?;
            if n == 0 {
                return Err(format!(
                    "Unexpected end of block source at offset {}",
                    offset.saturating_add(done as u64)
                ));
            }
            done += n;
        }
        Ok(())
    }

    fn read_vec_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        if offset >= self.len() || len == 0 {
            return Ok(Vec::new());
        }
        let max_len = (self.len() - offset).min(len as u64) as usize;
        let mut buf = vec![0u8; max_len];
        let mut done = 0usize;
        while done < max_len {
            let n = self.read_at(offset.saturating_add(done as u64), &mut buf[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        buf.truncate(done);
        Ok(buf)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceTarget {
    ImageFile { path: PathBuf },
    PhysicalDrive { disk_number: u32 },
    VolumeLetter { letter: char },
    DevicePath { path: PathBuf },
}

impl SourceTarget {
    pub fn display_label(&self) -> String {
        match self {
            SourceTarget::ImageFile { path } => path.to_string_lossy().into_owned(),
            SourceTarget::PhysicalDrive { disk_number } => {
                format!(r"\\.\PhysicalDrive{disk_number}")
            }
            SourceTarget::VolumeLetter { letter } => {
                format!(r"\\.\{}:", letter.to_ascii_uppercase())
            }
            SourceTarget::DevicePath { path } => path.to_string_lossy().into_owned(),
        }
    }
}

/// Regular `.img` / `.dd` / `.raw` file block source.
pub struct FileBlockSource {
    file: File,
    len: u64,
    sector_size: u32,
}

impl FileBlockSource {
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("Failed to open image file '{}': {e}", path.display()))?;
        let len = file
            .metadata()
            .map_err(|e| format!("Failed to read image metadata: {e}"))?
            .len();
        Ok(Self {
            file,
            len,
            sector_size: 512,
        })
    }

    pub fn with_sector_size(mut self, sector_size: u32) -> Self {
        self.sector_size = sector_size.clamp(512, 4096);
        self
    }
}

impl BlockSource for FileBlockSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.len - offset).min(buf.len() as u64) as usize;
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("Seek failed at offset {offset}: {e}"))?;
        self.file
            .read(&mut buf[..max_len])
            .map_err(|e| format!("Read failed at offset {offset}: {e}"))
    }
}

/// Sub-range view over an existing [`BlockSource`] (for scanning a partition inside a disk/image).
pub struct SliceBlockSource<S> {
    inner: S,
    base_offset: u64,
    length: u64,
}

impl<S: BlockSource> SliceBlockSource<S> {
    pub fn new(inner: S, base_offset: u64, length: u64) -> Self {
        let clamped_base = base_offset.min(inner.len());
        let clamped_len = length.min(inner.len().saturating_sub(clamped_base));
        Self {
            inner,
            base_offset: clamped_base,
            length: clamped_len,
        }
    }
}

impl<S: BlockSource> BlockSource for SliceBlockSource<S> {
    fn len(&self) -> u64 {
        self.length
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.length - offset).min(buf.len() as u64) as usize;
        self.inner
            .read_at(self.base_offset.saturating_add(offset), &mut buf[..max_len])
    }
}

impl BlockSource for Box<dyn BlockSource> {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn sector_size(&self) -> u32 {
        (**self).sector_size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        (**self).read_at(offset, buf)
    }
}

impl BlockSource for &mut dyn BlockSource {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn sector_size(&self) -> u32 {
        (**self).sector_size()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        (**self).read_at(offset, buf)
    }
}

/// In-memory byte vector block source for deterministic unit and integration tests.
pub struct MemBlockSource {
    data: Vec<u8>,
    sector_size: u32,
}

impl MemBlockSource {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            sector_size: 512,
        }
    }

    pub fn with_sector_size(mut self, sector_size: u32) -> Self {
        self.sector_size = sector_size.clamp(512, 4096);
        self
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }
}

impl BlockSource for MemBlockSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.len() || buf.is_empty() {
            return Ok(0);
        }
        let start = offset as usize;
        let max_len = (self.data.len() - start).min(buf.len());
        buf[..max_len].copy_from_slice(&self.data[start..start + max_len]);
        Ok(max_len)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RawReadOptions {
    pub direct_io: bool,
    pub scsi_passthrough: bool,
    pub io_timeout_secs: u32,
}

impl Default for RawReadOptions {
    fn default() -> Self {
        Self {
            direct_io: true,
            scsi_passthrough: false,
            io_timeout_secs: 5,
        }
    }
}

#[cfg(windows)]
mod win_raw {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, SetFilePointerEx, WriteFile, FILE_BEGIN,
        FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
    const IOCTL_SCSI_PASS_THROUGH_DIRECT: u32 = 0x0004_D014;
    const SCSI_IOCTL_DATA_IN: u8 = 1;
    const ALIGN_CAP: usize = 4 * 1024 * 1024;

    #[repr(C)]
    struct ScsiPassThroughDirect {
        length: u16,
        scsi_status: u8,
        path_id: u8,
        target_id: u8,
        lun: u8,
        cdb_length: u8,
        sense_info_length: u8,
        data_in: u8,
        data_transfer_length: u32,
        time_out_value: u32,
        data_buffer: *mut std::ffi::c_void,
        sense_info_offset: u32,
        cdb: [u8; 16],
    }

    #[repr(C)]
    struct SptdWithSense {
        sptd: ScsiPassThroughDirect,
        _filler: u32,
        sense: [u8; 32],
    }

    struct WinHandle(HANDLE);
    unsafe impl Send for WinHandle {}
    impl Drop for WinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct AlignedBuf {
        ptr: *mut u8,
        len: usize,
    }
    unsafe impl Send for AlignedBuf {}
    impl AlignedBuf {
        fn alloc(len: usize) -> Result<Self, String> {
            let alloc_len = len.max(4096).div_ceil(4096) * 4096;
            let ptr = unsafe {
                VirtualAlloc(null(), alloc_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
            } as *mut u8;
            if ptr.is_null() {
                return Err("Failed to allocate page-aligned raw disk buffer.".into());
            }
            Ok(Self {
                ptr,
                len: alloc_len,
            })
        }
        fn as_mut_slice(&mut self) -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
        }
        fn as_slice(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }
    impl Drop for AlignedBuf {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    VirtualFree(self.ptr.cast(), 0, MEM_RELEASE);
                }
            }
        }
    }

    fn open_handle(path: &str, access: u32, flags: u32) -> Result<WinHandle, String> {
        let wide: Vec<u16> = std::ffi::OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                flags,
                null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(format!(
                "Failed to open raw device '{path}': {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(WinHandle(h))
    }

    fn query_length(h: HANDLE) -> Result<u64, String> {
        let mut length = 0u64;
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_DISK_GET_LENGTH_INFO,
                null(),
                0,
                (&mut length as *mut u64).cast(),
                8,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 || length == 0 {
            return Err(format!(
                "Failed to query raw disk length: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(length)
    }

    fn query_sector_size(h: HANDLE) -> u32 {
        // DISK_GEOMETRY_EX begins with DISK_GEOMETRY (24 bytes); BytesPerSector is at offset 20.
        let mut buf = [0u8; 64];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                null(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok != 0 && returned >= 24 {
            let bps = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
            if bps == 512 || bps == 1024 || bps == 2048 || bps == 4096 {
                return bps;
            }
        }
        512
    }

    pub struct RawDiskBlockSource {
        handle: WinHandle,
        len: u64,
        sector_size: u32,
        staging: AlignedBuf,
        scsi_enabled: bool,
        io_timeout_secs: u32,
    }

    impl RawDiskBlockSource {
        pub fn open_path(path: &str, opts: RawReadOptions) -> Result<Self, String> {
            let flags = if opts.direct_io {
                FILE_FLAG_NO_BUFFERING
            } else {
                0
            };
            let (handle, scsi_enabled) = if opts.scsi_passthrough {
                // Win32 IOCTL_SCSI_PASS_THROUGH_DIRECT requires GENERIC_READ | GENERIC_WRITE even for read-only READ(16).
                match open_handle(path, GENERIC_READ | GENERIC_WRITE, flags) {
                    Ok(h) => (h, true),
                    Err(_) => (open_handle(path, GENERIC_READ, flags)?, false),
                }
            } else {
                (open_handle(path, GENERIC_READ, flags)?, false)
            };
            let len = query_length(handle.0)?;
            let sector_size = query_sector_size(handle.0);
            let staging = AlignedBuf::alloc(1024 * 1024)?;
            Ok(Self {
                handle,
                len,
                sector_size,
                staging,
                scsi_enabled,
                io_timeout_secs: opts.io_timeout_secs.clamp(1, 30),
            })
        }

        /// Issues a strictly read-only SCSI `READ(16)` (0x88) with configurable per-command timeout.
        /// Returns `Err(())` if the controller refuses SPTD (caller should fall back to ReadFile),
        /// or `Ok(Err(msg))` when the drive reported a real SCSI timeout/medium error.
        fn try_read_scsi16(
            &mut self,
            lba: u64,
            blocks: u32,
            dst_ptr: *mut u8,
            byte_len: u32,
        ) -> Result<Result<(), String>, ()> {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x88; // READ(16)
            cdb[2..10].copy_from_slice(&lba.to_be_bytes());
            cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            let mut req = SptdWithSense {
                sptd: ScsiPassThroughDirect {
                    length: std::mem::size_of::<ScsiPassThroughDirect>() as u16,
                    scsi_status: 0,
                    path_id: 0,
                    target_id: 0,
                    lun: 0,
                    cdb_length: 16,
                    sense_info_length: 32,
                    data_in: SCSI_IOCTL_DATA_IN,
                    data_transfer_length: byte_len,
                    time_out_value: self.io_timeout_secs,
                    data_buffer: dst_ptr.cast(),
                    sense_info_offset: std::mem::offset_of!(SptdWithSense, sense) as u32,
                    cdb,
                },
                _filler: 0,
                sense: [0u8; 32],
            };
            let mut ret = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    self.handle.0,
                    IOCTL_SCSI_PASS_THROUGH_DIRECT,
                    (&req as *const SptdWithSense).cast(),
                    std::mem::size_of::<SptdWithSense>() as u32,
                    (&mut req as *mut SptdWithSense).cast(),
                    std::mem::size_of::<SptdWithSense>() as u32,
                    &mut ret,
                    null_mut(),
                )
            };
            if ok == 0 {
                // Unsupported ioctl / USB bridge refuses SPTD — fall back to ReadFile permanently.
                return Err(());
            }
            if req.sptd.scsi_status != 0 {
                let sense_key = req.sense[2] & 0x0F;
                let asc = req.sense[12];
                let ascq = req.sense[13];
                return Ok(Err(format!(
                    "SCSI READ(16) error at LBA {lba}: status=0x{:02x} sense=0x{sense_key:02x} asc=0x{asc:02x} ascq=0x{ascq:02x}",
                    req.sptd.scsi_status
                )));
            }
            Ok(Ok(()))
        }
    }

    impl BlockSource for RawDiskBlockSource {
        fn len(&self) -> u64 {
            self.len
        }

        fn sector_size(&self) -> u32 {
            self.sector_size
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            if offset >= self.len || buf.is_empty() {
                return Ok(0);
            }
            let align = u64::from(self.sector_size.max(512));
            let remaining = (self.len - offset).min(buf.len() as u64);
            let aligned_start = (offset / align) * align;
            let skip = (offset - aligned_start) as usize;
            let max_aligned_read = (self.len - aligned_start) / align * align;
            if max_aligned_read == 0 {
                return Ok(0);
            }
            let want_end = (skip as u64 + remaining).div_ceil(align) * align;
            let read_len = want_end.min(max_aligned_read).min(ALIGN_CAP as u64) as usize;
            if read_len > self.staging.len {
                self.staging = AlignedBuf::alloc(read_len)?;
            }
            if self.scsi_enabled {
                let lba = aligned_start / align;
                let blocks = (read_len as u64 / align) as u32;
                let dst_ptr = self.staging.as_mut_slice().as_mut_ptr();
                match self.try_read_scsi16(lba, blocks, dst_ptr, read_len as u32) {
                    Ok(Ok(())) => {
                        let take = (read_len - skip).min(remaining as usize);
                        buf[..take].copy_from_slice(&self.staging.as_slice()[skip..skip + take]);
                        return Ok(take);
                    }
                    Ok(Err(scsi_err)) => return Err(scsi_err),
                    Err(()) => {
                        self.scsi_enabled = false;
                    }
                }
            }
            let mut new_pos = 0i64;
            let seek_ok = unsafe {
                SetFilePointerEx(
                    self.handle.0,
                    aligned_start as i64,
                    &mut new_pos,
                    FILE_BEGIN,
                )
            };
            if seek_ok == 0 {
                return Err(format!(
                    "Raw disk seek failed at offset {aligned_start}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut got = 0u32;
            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    self.staging.as_mut_slice().as_mut_ptr().cast(),
                    read_len as u32,
                    &mut got,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "Raw disk read failed at offset {aligned_start}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let got = got as usize;
            if got <= skip {
                return Ok(0);
            }
            let take = (got - skip).min(remaining as usize);
            buf[..take].copy_from_slice(&self.staging.as_slice()[skip..skip + take]);
            Ok(take)
        }
    }

    pub fn write_raw_sectors(path: &str, offset: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let h = open_handle(
            path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
        )?;
        let align = u64::from(query_sector_size(h.0).max(512));
        let disk_len = query_length(h.0)?;
        if offset.saturating_add(data.len() as u64) > disk_len {
            return Err("Sector write exceeds raw device length.".into());
        }
        let aligned_start = (offset / align) * align;
        let skip = (offset - aligned_start) as usize;
        let aligned_len = ((skip as u64 + data.len() as u64).div_ceil(align) * align) as usize;
        let mut buf = AlignedBuf::alloc(aligned_len)?;
        if skip > 0 || aligned_len > data.len() {
            let mut new_pos = 0i64;
            if unsafe { SetFilePointerEx(h.0, aligned_start as i64, &mut new_pos, FILE_BEGIN) } == 0
            {
                return Err(format!(
                    "Raw disk seek failed before read-modify-write: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut got = 0u32;
            if unsafe {
                ReadFile(
                    h.0,
                    buf.as_mut_slice().as_mut_ptr().cast(),
                    aligned_len as u32,
                    &mut got,
                    null_mut(),
                )
            } == 0
            {
                return Err(format!(
                    "Raw disk read failed before sector write: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        buf.as_mut_slice()[skip..skip + data.len()].copy_from_slice(data);
        let mut new_pos = 0i64;
        if unsafe { SetFilePointerEx(h.0, aligned_start as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(format!(
                "Raw disk seek failed before sector write: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut written = 0u32;
        if unsafe {
            WriteFile(
                h.0,
                buf.as_slice().as_ptr().cast(),
                aligned_len as u32,
                &mut written,
                null_mut(),
            )
        } == 0
            || written as usize != aligned_len
        {
            return Err(format!(
                "Raw disk write failed at offset {aligned_start}: {}",
                std::io::Error::last_os_error()
            ));
        }
        unsafe {
            FlushFileBuffers(h.0);
        }
        Ok(())
    }
}

#[cfg(unix)]
mod unix_raw {
    use super::*;
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;

    #[cfg(target_os = "linux")]
    const O_DIRECT: i32 = 0x4000;
    #[cfg(target_os = "linux")]
    const SG_IO: u64 = 0x2285;
    #[cfg(target_os = "linux")]
    const SG_DXFER_FROM_DEV: i32 = -3;

    #[cfg(target_os = "linux")]
    #[repr(C)]
    struct SgIoHdr {
        interface_id: i32,
        dxfer_direction: i32,
        cmd_len: u8,
        mx_sb_len: u8,
        iovec_count: u16,
        dxfer_len: u32,
        dxferp: *mut std::ffi::c_void,
        cmdp: *const u8,
        sbp: *mut u8,
        timeout: u32,
        flags: u32,
        pack_id: i32,
        usr_ptr: *mut std::ffi::c_void,
        status: u8,
        masked_status: u8,
        msg_status: u8,
        sb_len_wr: u8,
        host_status: u16,
        driver_status: u16,
        resid: i32,
        duration: u32,
        info: u32,
    }

    #[cfg(target_os = "linux")]
    extern "C" {
        fn ioctl(fd: i32, request: u64, ...) -> i32;
    }

    pub struct RawDiskBlockSource {
        file: File,
        len: u64,
        sector_size: u32,
        direct_io: bool,
        scsi_enabled: bool,
        io_timeout_secs: u32,
    }

    impl RawDiskBlockSource {
        pub fn open_path(path: &str, opts: RawReadOptions) -> Result<Self, String> {
            let mut file = if opts.direct_io {
                #[cfg(target_os = "linux")]
                {
                    OpenOptions::new()
                        .read(true)
                        .custom_flags(O_DIRECT)
                        .open(path)
                        .or_else(|_| OpenOptions::new().read(true).open(path))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    OpenOptions::new().read(true).open(path)
                }
            } else {
                OpenOptions::new().read(true).open(path)
            }
            .map_err(|e| format!("Failed to open block device '{path}': {e}"))?;
            let len = file
                .seek(SeekFrom::End(0))
                .map_err(|e| format!("Failed to query block device length for '{path}': {e}"))?;
            let _ = file.seek(SeekFrom::Start(0));
            Ok(Self {
                file,
                len,
                sector_size: 512,
                direct_io: opts.direct_io,
                scsi_enabled: cfg!(target_os = "linux") && opts.scsi_passthrough,
                io_timeout_secs: opts.io_timeout_secs.clamp(1, 30),
            })
        }

        #[cfg(target_os = "linux")]
        fn try_read_sg_io(
            &mut self,
            lba: u64,
            blocks: u32,
            dst: &mut [u8],
        ) -> Result<Result<(), String>, ()> {
            let mut cdb = [0u8; 16];
            cdb[0] = 0x88; // READ(16)
            cdb[2..10].copy_from_slice(&lba.to_be_bytes());
            cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
            let mut sense = [0u8; 32];
            let mut hdr = SgIoHdr {
                interface_id: b'S' as i32,
                dxfer_direction: SG_DXFER_FROM_DEV,
                cmd_len: 16,
                mx_sb_len: 32,
                iovec_count: 0,
                dxfer_len: dst.len() as u32,
                dxferp: dst.as_mut_ptr().cast(),
                cmdp: cdb.as_ptr(),
                sbp: sense.as_mut_ptr(),
                timeout: self.io_timeout_secs.saturating_mul(1000),
                flags: 0,
                pack_id: 0,
                usr_ptr: std::ptr::null_mut(),
                status: 0,
                masked_status: 0,
                msg_status: 0,
                sb_len_wr: 0,
                host_status: 0,
                driver_status: 0,
                resid: 0,
                duration: 0,
                info: 0,
            };
            let rc = unsafe { ioctl(self.file.as_raw_fd(), SG_IO, &mut hdr as *mut SgIoHdr) };
            if rc < 0 {
                return Err(());
            }
            if hdr.status != 0 || hdr.host_status != 0 || hdr.driver_status != 0 {
                return Ok(Err(format!(
                    "SG_IO READ(16) error at LBA {lba}: status=0x{:02x} host=0x{:04x} drv=0x{:04x}",
                    hdr.status, hdr.host_status, hdr.driver_status
                )));
            }
            Ok(Ok(()))
        }
    }

    impl BlockSource for RawDiskBlockSource {
        fn len(&self) -> u64 {
            self.len
        }

        fn sector_size(&self) -> u32 {
            self.sector_size
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
            if offset >= self.len || buf.is_empty() {
                return Ok(0);
            }
            let max_len = (self.len - offset).min(buf.len() as u64) as usize;
            #[cfg(target_os = "linux")]
            if self.scsi_enabled && offset.is_multiple_of(512) && max_len.is_multiple_of(512) {
                let lba = offset / 512;
                let blocks = (max_len / 512) as u32;
                match self.try_read_sg_io(lba, blocks, &mut buf[..max_len]) {
                    Ok(Ok(())) => return Ok(max_len),
                    Ok(Err(e)) => return Err(e),
                    Err(()) => {
                        self.scsi_enabled = false;
                    }
                }
            }
            if !self.direct_io
                || (offset.is_multiple_of(512)
                    && max_len.is_multiple_of(512)
                    && (buf.as_ptr() as usize).is_multiple_of(512))
            {
                return self
                    .file
                    .read_at(&mut buf[..max_len], offset)
                    .map_err(|e| format!("Block device read failed at offset {offset}: {e}"));
            }
            let align = 4096u64;
            let aligned_start = (offset / align) * align;
            let skip = (offset - aligned_start) as usize;
            let aligned_len = ((skip + max_len).div_ceil(4096)) * 4096;
            let mut aligned = vec![0u8; aligned_len + 4096];
            let misalign = (aligned.as_ptr() as usize) % 4096;
            let start_idx = if misalign == 0 { 0 } else { 4096 - misalign };
            let got = self
                .file
                .read_at(
                    &mut aligned[start_idx..start_idx + aligned_len],
                    aligned_start,
                )
                .map_err(|e| {
                    format!("Block device aligned read failed at offset {aligned_start}: {e}")
                })?;
            if got <= skip {
                return Ok(0);
            }
            let take = (got - skip).min(max_len);
            buf[..take].copy_from_slice(&aligned[start_idx + skip..start_idx + skip + take]);
            Ok(take)
        }
    }

    pub fn write_raw_sectors(path: &str, offset: u64, data: &[u8]) -> Result<(), String> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("Failed to open device '{path}' for writing: {e}"))?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("Seek failed on '{path}': {e}"))?;
        f.write_all(data)
            .map_err(|e| format!("Write failed on '{path}': {e}"))?;
        f.sync_all()
            .map_err(|e| format!("Flush failed on '{path}': {e}"))
    }
}

#[cfg(windows)]
pub use win_raw::RawDiskBlockSource;

#[cfg(unix)]
pub use unix_raw::RawDiskBlockSource;

pub fn open_block_source(
    target: &SourceTarget,
    direct_io: bool,
) -> Result<Box<dyn BlockSource>, String> {
    open_block_source_with_options(
        target,
        RawReadOptions {
            direct_io,
            ..RawReadOptions::default()
        },
    )
}

pub fn open_block_source_with_options(
    target: &SourceTarget,
    opts: RawReadOptions,
) -> Result<Box<dyn BlockSource>, String> {
    match target {
        SourceTarget::ImageFile { path } => Ok(Box::new(FileBlockSource::open(path)?)),
        SourceTarget::PhysicalDrive { disk_number } => {
            #[cfg(windows)]
            {
                let path = format!(r"\\.\PhysicalDrive{disk_number}");
                Ok(Box::new(RawDiskBlockSource::open_path(&path, opts)?))
            }
            #[cfg(not(windows))]
            {
                let _ = (disk_number, opts);
                Err("Windows PhysicalDrive access is only available on Windows.".into())
            }
        }
        SourceTarget::VolumeLetter { letter } => {
            #[cfg(windows)]
            {
                let upper = letter.to_ascii_uppercase();
                if !upper.is_ascii_uppercase() {
                    return Err("Invalid volume letter.".into());
                }
                let path = format!(r"\\.\{upper}:");
                Ok(Box::new(RawDiskBlockSource::open_path(&path, opts)?))
            }
            #[cfg(not(windows))]
            {
                let _ = (letter, opts);
                Err("Windows volume access is only available on Windows.".into())
            }
        }
        SourceTarget::DevicePath { path } => {
            let s = path.to_string_lossy();
            #[cfg(unix)]
            {
                Ok(Box::new(RawDiskBlockSource::open_path(&s, opts)?))
            }
            #[cfg(windows)]
            {
                Ok(Box::new(RawDiskBlockSource::open_path(&s, opts)?))
            }
        }
    }
}

pub fn open_partition_source(
    target: &SourceTarget,
    offset: u64,
    length: Option<u64>,
    direct_io: bool,
) -> Result<Box<dyn BlockSource>, String> {
    let base = open_block_source(target, direct_io)?;
    let total = base.len();
    if offset == 0 && length.is_none_or(|l| l >= total) {
        return Ok(base);
    }
    if offset >= total {
        return Err(format!(
            "Partition offset {offset} is beyond source length {total}."
        ));
    }
    let slice_len = length.unwrap_or(total - offset).min(total - offset);
    Ok(Box::new(SliceBlockSource::new(base, offset, slice_len)))
}

/// Writes raw bytes to an image file (all OSes) or a raw physical device (caller MUST enforce
/// safety guards, admin privileges, OS-disk block, confirmation token, and binary backup first).
pub fn write_raw_sectors_to_target(
    target: &SourceTarget,
    offset: u64,
    data: &[u8],
) -> Result<(), String> {
    match target {
        SourceTarget::ImageFile { path } => {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|e| {
                    format!(
                        "Failed to open image file '{}' for write: {e}",
                        path.display()
                    )
                })?;
            let file_len = file
                .metadata()
                .map_err(|e| format!("Failed to stat image file: {e}"))?
                .len();
            if offset.saturating_add(data.len() as u64) > file_len {
                return Err("Partition write exceeds image file size.".into());
            }
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("Seek failed on image file: {e}"))?;
            file.write_all(data)
                .map_err(|e| format!("Write failed on image file: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("Flush failed on image file: {e}"))
        }
        SourceTarget::PhysicalDrive { disk_number } => {
            #[cfg(windows)]
            {
                let path = format!(r"\\.\PhysicalDrive{disk_number}");
                win_raw::write_raw_sectors(&path, offset, data)
            }
            #[cfg(not(windows))]
            {
                let _ = (disk_number, offset, data);
                Err("Windows PhysicalDrive writes are only available on Windows.".into())
            }
        }
        SourceTarget::DevicePath { path } => {
            #[cfg(unix)]
            {
                unix_raw::write_raw_sectors(&path.to_string_lossy(), offset, data)
            }
            #[cfg(windows)]
            {
                win_raw::write_raw_sectors(&path.to_string_lossy(), offset, data)
            }
        }
        SourceTarget::VolumeLetter { .. } => Err(
            "Partition tables cannot be written to a volume handle; target the physical drive."
                .into(),
        ),
    }
}
