use super::*;
use std::collections::{BTreeMap, HashSet};
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_PropertyW, CM_Get_Device_IDW, CM_Get_Parent, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
};
use windows_sys::Win32::Devices::Properties::DEVPROP_TYPE_UINT32;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, DEVPROPKEY, ERROR_MORE_DATA, GENERIC_READ, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    FILE_SHARE_READ, FILE_SHARE_WRITE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    NVMeDataTypeIdentify, NVMeDataTypeLogPage, ProtocolTypeNvme,
    StorageAdapterProtocolSpecificProperty, StorageDeviceIdProperty,
    StorageDeviceProtocolSpecificProperty, StorageIdAssocDevice, StorageIdCodeSetAscii,
    StorageIdCodeSetBinary, StorageIdCodeSetUtf8, StorageIdTypeEUI64, StorageIdTypeFCPHName,
    StorageIdTypeScsiNameString, DISK_EXTENT, DISK_PERFORMANCE, DRIVE_LAYOUT_INFORMATION_EX,
    GUID_DEVINTERFACE_DISK, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_PERFORMANCE,
    IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_ID_DESCRIPTOR, STORAGE_DEVICE_NUMBER,
    STORAGE_IDENTIFIER, STORAGE_PROPERTY_QUERY, STORAGE_PROTOCOL_DATA_DESCRIPTOR,
    STORAGE_PROTOCOL_SPECIFIC_DATA, STORAGE_WRITE_CACHE_PROPERTY, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::Power::{
    GetPwrCapabilities, PowerGetActiveScheme, PowerReadACValueIndex, SYSTEM_POWER_CAPABILITIES,
};
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
    SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

const FILE_DEVICE_DISK: u32 = 7;
const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub struct OwnedHandle(pub HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedDevInfo(HDEVINFO);
impl Drop for OwnedDevInfo {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != -1isize {
            unsafe {
                SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
}

struct OwnedService(SC_HANDLE);
impl Drop for OwnedService {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

pub fn open_device(path: &str, access: u32) -> Option<OwnedHandle> {
    let w = wide(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        None
    } else {
        Some(OwnedHandle(h))
    }
}

fn utf16_z(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn c_str(buf: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let end = buf[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[off..end]).trim().to_owned()
}

fn read_reg_dword(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    sub: &str,
    name: &str,
) -> Option<u32> {
    let sub_w = wide(sub);
    let name_w = wide(name);
    let mut val: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            hkey,
            sub_w.as_ptr(),
            name_w.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut val as *mut u32).cast(),
            &mut size,
        )
    };
    (rc == 0).then_some(val)
}

fn reg_sz_exists(hkey: windows_sys::Win32::System::Registry::HKEY, sub: &str, name: &str) -> bool {
    read_reg_sz(hkey, sub, name).is_some()
}

fn read_reg_sz(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    sub: &str,
    name: &str,
) -> Option<String> {
    let sub_w = wide(sub);
    let name_w = wide(name);
    let mut buf = [0u16; 512];
    let mut size: u32 = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            hkey,
            sub_w.as_ptr(),
            name_w.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 || size <= 2 {
        return None;
    }
    let chars = (size as usize / 2).min(buf.len());
    let text = utf16_z(&buf[..chars]);
    (!text.is_empty()).then_some(text)
}

fn service_running(name: &str) -> Option<bool> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return None;
    }
    let _scm = OwnedService(scm);
    let name_w = wide(name);
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        return None;
    }
    let _svc = OwnedService(svc);
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    let ok = unsafe { QueryServiceStatus(svc, &mut status) };
    (ok != 0).then_some(status.dwCurrentState == SERVICE_RUNNING)
}

pub fn read_power_ac_index(subgroup: GUID, setting: GUID) -> Option<u32> {
    let mut scheme: *mut GUID = null_mut();
    if unsafe { PowerGetActiveScheme(null_mut(), &mut scheme) } != 0 || scheme.is_null() {
        return None;
    }
    let mut val: u32 = 0;
    let rc = unsafe { PowerReadACValueIndex(null_mut(), scheme, &subgroup, &setting, &mut val) };
    unsafe {
        LocalFree(scheme.cast());
    }
    (rc == 0).then_some(val)
}

fn read_aspm_ac() -> Option<u32> {
    read_power_ac_index(
        GUID::from_u128(0x501a4d13_42af_4429_9fd1_a8218c268e20),
        GUID::from_u128(0xee12f906_d277_404b_b6da_e5fa1a576df5),
    )
}

pub fn read_ahci_lpm_ac() -> Option<u32> {
    read_power_ac_index(
        GUID::from_u128(0x0012ee47_9041_4b5d_9b77_535fba8b1442),
        GUID::from_u128(0x0b2d69d7_a2a1_449c_9680_f91c70521c60),
    )
}

pub fn read_disk_idle_timeout_ac() -> Option<u32> {
    read_power_ac_index(
        GUID::from_u128(0x0012ee47_9041_4b5d_9b77_535fba8b1442),
        GUID::from_u128(0x6738e2c4_e8a5_4a42_b16a_e040e769756e),
    )
}

fn query_usb_ids(dev_path: &str, dev_inst: Option<u32>) -> Option<(u16, u16)> {
    if let Some(ids) = crate::usb_bridge::parse_usb_vid_pid(dev_path) {
        return Some(ids);
    }
    let mut current = dev_inst?;
    for _ in 0..4 {
        let mut buf = [0u16; 512];
        if unsafe { CM_Get_Device_IDW(current, buf.as_mut_ptr(), buf.len() as u32, 0) } == 0 {
            let id_str = utf16_z(&buf);
            if let Some(ids) = crate::usb_bridge::parse_usb_vid_pid(&id_str) {
                return Some(ids);
            }
        }
        let mut parent = 0u32;
        if unsafe { CM_Get_Parent(&mut parent, current, 0) } != 0 {
            break;
        }
        current = parent;
    }
    None
}

fn devnode_u32(inst: u32, pid: u32) -> Option<u32> {
    let key = DEVPROPKEY {
        fmtid: GUID::from_u128(0x3AB22E31_8264_4B4E_9AF5_A8D2D8E33E62),
        pid,
    };
    let mut ptype = 0u32;
    let mut buf = [0u8; 4];
    let mut len = 4u32;
    let rc =
        unsafe { CM_Get_DevNode_PropertyW(inst, &key, &mut ptype, buf.as_mut_ptr(), &mut len, 0) };
    (rc == 0 && ptype == DEVPROP_TYPE_UINT32 && len == 4).then(|| u32::from_ne_bytes(buf))
}

fn query_pcie_parent(dev_inst: u32) -> Option<Value> {
    let mut current = dev_inst;
    for _ in 0..3 {
        let mut parent = 0u32;
        if unsafe { CM_Get_Parent(&mut parent, current, 0) } != 0 {
            return None;
        }
        if let (Some(cg), Some(cw), Some(mg), Some(mw)) = (
            devnode_u32(parent, 9),
            devnode_u32(parent, 10),
            devnode_u32(parent, 11),
            devnode_u32(parent, 12),
        ) {
            if cg > 0 && cw > 0 && mg > 0 && mw > 0 {
                return Some(json!({
                    "current_gen": cg,
                    "current_width": cw,
                    "max_gen": mg,
                    "max_width": mw
                }));
            }
        }
        current = parent;
    }
    None
}

fn query_write_cache(h: HANDLE) -> Value {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: 4, // StorageDeviceWriteCacheProperty
        QueryType: 0,
        AdditionalParameters: [0],
    };
    let mut buf = [0u8; 64];
    let mut ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast(),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    if ok == 0 || (ret as usize) < std::mem::size_of::<STORAGE_WRITE_CACHE_PROPERTY>() {
        return Value::Null;
    }
    let prop: STORAGE_WRITE_CACHE_PROPERTY =
        unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
    let cache_type = match prop.WriteCacheType {
        1 => "none",
        2 => "write_back",
        3 => "write_through",
        _ => "unknown",
    };
    let enabled = match prop.WriteCacheEnabled {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    };
    let changeable = prop.WriteCacheChangeable == 2;
    json!({
        "type": cache_type,
        "enabled": enabled,
        "changeable": changeable,
        "flush_supported": prop.FlushCacheSupported
    })
}

fn query_layout(h: HANDLE) -> Value {
    let mut buf_len = 16384usize;
    let mut buf = vec![0u8; buf_len];
    let mut ret = 0u32;
    let mut ok = 0;
    for _ in 0..3 {
        buf.resize(buf_len, 0);
        ret = 0;
        ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                null(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if ok != 0 {
            break;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == 122 && buf_len < 256 * 1024 {
            buf_len *= 4;
            continue;
        }
        break;
    }
    let header_size = std::mem::offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
    let ret_len = (ret as usize).min(buf.len());
    if ok == 0 || ret_len < header_size {
        return Value::Null;
    }
    let style = u32::from_ne_bytes(buf[0..4].try_into().unwrap_or([0; 4]));
    let count = u32::from_ne_bytes(buf[4..8].try_into().unwrap_or([0; 4])) as usize;
    let entry_size = std::mem::size_of::<PARTITION_INFORMATION_EX>();
    let mut allocated_bytes: u64 = 0;
    let mut misaligned_partitions: u64 = 0;
    let mut active_partitions: u64 = 0;
    for i in 0..count {
        let Some(off) = i
            .checked_mul(entry_size)
            .and_then(|n| header_size.checked_add(n))
        else {
            break;
        };
        if off.checked_add(entry_size).is_none_or(|end| end > ret_len) {
            break;
        }
        let part: PARTITION_INFORMATION_EX =
            unsafe { std::ptr::read_unaligned(buf[off..].as_ptr().cast()) };
        if part.PartitionLength <= 0 {
            continue;
        }
        let is_active = if style == 1 {
            let gpt = unsafe { part.Anonymous.Gpt };
            gpt.PartitionType.data1 != 0
                || gpt.PartitionType.data2 != 0
                || gpt.PartitionType.data3 != 0
                || gpt.PartitionType.data4 != [0; 8]
        } else if style == 0 {
            part.PartitionNumber > 0
        } else {
            false
        };
        if !is_active {
            continue;
        }
        active_partitions += 1;
        allocated_bytes = allocated_bytes.saturating_add(part.PartitionLength as u64);
        if part.StartingOffset < 0 || !(part.StartingOffset as u64).is_multiple_of(4096) {
            misaligned_partitions += 1;
        }
    }
    json!({
        "style": match style { 0 => "MBR", 1 => "GPT", _ => "RAW" },
        "partition_count": active_partitions,
        "allocated_bytes": allocated_bytes,
        "misaligned_partitions": misaligned_partitions
    })
}

fn push_unique_id(out: &mut Vec<String>, id: String) {
    if !out.iter().any(|existing| existing == &id) {
        out.push(id);
    }
}

fn query_device_ids(h: HANDLE) -> Vec<String> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceIdProperty,
        QueryType: 0,
        AdditionalParameters: [0],
    };
    let mut buf = vec![0u8; 4096];
    let mut ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast(),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    if ok == 0 || (ret as usize) < std::mem::size_of::<STORAGE_DEVICE_ID_DESCRIPTOR>() {
        return Vec::new();
    }
    let desc: STORAGE_DEVICE_ID_DESCRIPTOR =
        unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
    let usable = (ret as usize).min(desc.Size as usize).min(buf.len());
    let mut offset = std::mem::offset_of!(STORAGE_DEVICE_ID_DESCRIPTOR, Identifiers);
    let hdr_sz = std::mem::size_of::<STORAGE_IDENTIFIER>();
    let id_field_off = std::mem::offset_of!(STORAGE_IDENTIFIER, Identifier);
    let mut ids = Vec::new();
    for _ in 0..desc.NumberOfIdentifiers.min(64) {
        if offset + hdr_sz > usable {
            break;
        }
        let id: STORAGE_IDENTIFIER =
            unsafe { std::ptr::read_unaligned(buf[offset..].as_ptr().cast()) };
        let id_start = offset + id_field_off;
        let id_len = id.IdentifierSize as usize;
        if id_start.saturating_add(id_len) > usable {
            break;
        }
        let slice = &buf[id_start..id_start + id_len];
        if id.Association == StorageIdAssocDevice {
            if id.CodeSet == StorageIdCodeSetBinary
                && (id.Type == StorageIdTypeEUI64 || id.Type == StorageIdTypeFCPHName)
                && matches!(id_len, 8 | 16)
            {
                if slice.iter().any(|&b| b != 0) {
                    push_unique_id(&mut ids, hex_bytes(slice));
                }
            } else if (id.CodeSet == StorageIdCodeSetAscii || id.CodeSet == StorageIdCodeSetUtf8)
                && id.Type == StorageIdTypeScsiNameString
            {
                if let Ok(text) = std::str::from_utf8(slice) {
                    let low = text
                        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
                        .to_ascii_lowercase();
                    let stripped = low
                        .strip_prefix("eui.")
                        .or_else(|| low.strip_prefix("naa."))
                        .or_else(|| low.strip_prefix("nguid."))
                        .unwrap_or(&low);
                    let hex: String = stripped
                        .chars()
                        .filter(|c| !matches!(c, '_' | '-' | '.') && !c.is_ascii_whitespace())
                        .collect();
                    if matches!(hex.len(), 16 | 32)
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        && hex.bytes().any(|b| b != b'0')
                    {
                        push_unique_id(&mut ids, hex);
                    }
                }
            }
        }
        if id.NextOffset == 0 {
            break;
        }
        offset = offset.saturating_add(id.NextOffset as usize);
    }
    ids
}

fn query_nvme_protocol_data(
    h: HANDLE,
    data_type: u32,
    req_value: u32,
    sub_value: u32,
    data_len: u32,
    min_len: usize,
    reject_all_zero: bool,
) -> Option<Vec<u8>> {
    let hdr_off = std::mem::offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
    let proto_size = std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
    let total_size = hdr_off + proto_size + data_len as usize;
    let desc_off = std::mem::offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
    for prop_id in [
        StorageAdapterProtocolSpecificProperty,
        StorageDeviceProtocolSpecificProperty,
    ] {
        let mut in_buf = vec![0u8; total_size];
        in_buf[0..4].copy_from_slice(&prop_id.to_ne_bytes());
        in_buf[4..8].copy_from_slice(&0i32.to_ne_bytes());
        let spec = STORAGE_PROTOCOL_SPECIFIC_DATA {
            ProtocolType: ProtocolTypeNvme,
            DataType: data_type,
            ProtocolDataRequestValue: req_value,
            ProtocolDataRequestSubValue: sub_value,
            ProtocolDataOffset: proto_size as u32,
            ProtocolDataLength: data_len,
            FixedProtocolReturnData: 0,
            ProtocolDataRequestSubValue2: 0,
            ProtocolDataRequestSubValue3: 0,
            ProtocolDataRequestSubValue4: 0,
        };
        unsafe {
            std::ptr::write_unaligned(in_buf[hdr_off..].as_mut_ptr().cast(), spec);
        }
        let mut out_buf = vec![0u8; total_size];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                in_buf.as_ptr().cast(),
                in_buf.len() as u32,
                out_buf.as_mut_ptr().cast(),
                out_buf.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if ok == 0 || (ret as usize) < std::mem::size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>() {
            continue;
        }
        let desc: STORAGE_PROTOCOL_DATA_DESCRIPTOR =
            unsafe { std::ptr::read_unaligned(out_buf.as_ptr().cast()) };
        let pd = desc.ProtocolSpecificData;
        if pd.ProtocolDataOffset < proto_size as u32 || (pd.ProtocolDataLength as usize) < min_len {
            continue;
        }
        let data_start = desc_off.saturating_add(pd.ProtocolDataOffset as usize);
        let data_end = data_start.saturating_add(pd.ProtocolDataLength as usize);
        if data_end <= (ret as usize).min(out_buf.len()) {
            let slice = &out_buf[data_start..data_end];
            if reject_all_zero && slice.iter().all(|&b| b == 0) {
                continue;
            }
            return Some(slice.to_vec());
        }
    }
    None
}

fn query_nvme_identify_raw(h: HANDLE, cns: u32, nsid: u32) -> Option<Vec<u8>> {
    query_nvme_protocol_data(h, NVMeDataTypeIdentify as u32, cns, nsid, 4096, 128, false)
}

fn query_nvme_log_page_raw(
    h: HANDLE,
    log_id: u32,
    data_len: u32,
    min_len: usize,
    reject_all_zero: bool,
) -> Option<Vec<u8>> {
    for sub_value in [0u32, 0xFFFF_FFFFu32, 1u32] {
        if let Some(data) = query_nvme_protocol_data(
            h,
            NVMeDataTypeLogPage as u32,
            log_id,
            sub_value,
            data_len,
            min_len,
            reject_all_zero,
        ) {
            return Some(data);
        }
    }
    None
}

fn query_bus_type(h: HANDLE) -> Option<u32> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: 0, // StorageDeviceProperty
        QueryType: 0,
        AdditionalParameters: [0],
    };
    let mut desc_buf = vec![0u8; 2048];
    let mut desc_ret = 0u32;
    let desc_ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast(),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            desc_buf.as_mut_ptr().cast(),
            desc_buf.len() as u32,
            &mut desc_ret,
            null_mut(),
        )
    };
    if desc_ok == 0 || (desc_ret as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }
    let desc: STORAGE_DEVICE_DESCRIPTOR =
        unsafe { std::ptr::read_unaligned(desc_buf.as_ptr().cast()) };
    Some(desc.BusType as u32)
}

fn query_ro_with_fallback<T>(
    h0: Option<&OwnedHandle>,
    dev_path: &str,
    h_read: &mut Option<OwnedHandle>,
    mut f: impl FnMut(HANDLE) -> Option<T>,
) -> Option<T> {
    if let Some(h) = h0 {
        if let Some(val) = f(h.0) {
            return Some(val);
        }
    }
    if h_read.is_none() {
        *h_read = open_device(dev_path, GENERIC_READ);
    }
    h_read.as_ref().and_then(|h| f(h.0))
}

pub fn read_nvme_smart_snapshot(disk_number: u32, device_name: &str) -> Option<Value> {
    let dev_path = format!("\\\\.\\PhysicalDrive{disk_number}");
    let h0 = open_device(&dev_path, 0);
    let mut h_read: Option<OwnedHandle> = None;
    let bus = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, query_bus_type);
    if !matches!(bus, Some(17 | 8 | 1 | 7)) {
        return None;
    }
    let ctrl = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
        query_nvme_identify_raw(h, 1, 0)
    })?;
    let smart_log = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
        query_nvme_log_page_raw(h, 0x02, 512, 200, true)
    })?;
    let ns = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
        query_nvme_identify_raw(h, 0, 1)
    });
    let disk_bytes =
        query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, query_length_bytes);
    build_nvme_smart_snapshot(
        device_name,
        &ctrl,
        ns.as_deref(),
        &smart_log,
        disk_bytes,
        chrono::Utc::now().timestamp(),
    )
}

pub fn read_nvme_logs_snapshot(disk_number: u32) -> Option<Value> {
    let dev_path = format!("\\\\.\\PhysicalDrive{disk_number}");
    let h0 = open_device(&dev_path, 0);
    let mut h_read: Option<OwnedHandle> = None;
    let bus = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, query_bus_type);
    if !matches!(bus, Some(17 | 8 | 1 | 7)) {
        return None;
    }
    let error_log = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
        query_nvme_log_page_raw(h, 0x01, 1024, 64, false)
    });
    let self_test_log = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
        query_nvme_log_page_raw(h, 0x06, 564, 4, false)
    });
    build_nvme_logs_snapshot(error_log.as_deref(), self_test_log.as_deref())
}

fn query_nvme_identify(h: HANDLE) -> (Option<String>, Option<String>, Vec<String>) {
    let mut nvme_serial = None;
    let mut nvme_model = None;
    let mut extra_ids = Vec::new();
    if let Some(ctrl) = query_nvme_identify_raw(h, 1, 0) {
        if ctrl.len() >= 64 {
            let sn = clean_ascii(&ctrl[4..24]);
            if !sn.is_empty() {
                nvme_serial = Some(sn);
            }
            let mn = clean_ascii(&ctrl[24..64]);
            if !mn.is_empty() {
                nvme_model = Some(mn);
            }
        }
    }
    if let Some(ns) = query_nvme_identify_raw(h, 0, 1) {
        if ns.len() >= 128 {
            let nguid = &ns[104..120];
            if nguid.iter().any(|&b| b != 0) {
                push_unique_id(&mut extra_ids, hex_bytes(nguid));
            }
            let eui64 = &ns[120..128];
            if eui64.iter().any(|&b| b != 0) {
                push_unique_id(&mut extra_ids, hex_bytes(eui64));
            }
        }
    }
    (nvme_serial, nvme_model, extra_ids)
}

fn query_volume_disk_extents(h: HANDLE) -> Option<(u32, bool)> {
    let hdr_sz = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
    let ext_sz = std::mem::size_of::<DISK_EXTENT>();
    for attempt in 0..2 {
        let cap = if attempt == 0 {
            512
        } else {
            hdr_sz + 64 * ext_sz
        };
        let mut buf = vec![0u8; cap];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                null(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if ok == 0 {
            if attempt == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA {
                continue;
            }
            return None;
        }
        if (ret as usize) < hdr_sz {
            return None;
        }
        let count = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        if count == 0 {
            return None;
        }
        let mut disk_num: Option<u32> = None;
        for i in 0..count {
            let off = hdr_sz + i * ext_sz;
            if off + ext_sz > ret as usize {
                return None;
            }
            let ext: DISK_EXTENT = unsafe { std::ptr::read_unaligned(buf[off..].as_ptr().cast()) };
            match disk_num {
                None => disk_num = Some(ext.DiskNumber),
                Some(d) if d != ext.DiskNumber => return None,
                Some(_) => {}
            }
        }
        return disk_num.map(|d| (d, count > 1));
    }
    None
}

fn query_length_bytes(h: HANDLE) -> Option<u64> {
    let mut len_val: i64 = 0;
    let mut len_ret = 0u32;
    if unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            (&mut len_val as *mut i64).cast(),
            std::mem::size_of::<i64>() as u32,
            &mut len_ret,
            null_mut(),
        )
    } != 0
        && len_val > 0
    {
        Some(len_val as u64)
    } else {
        None
    }
}

fn inspect_disk_device(
    dev_path: &str,
    dev_inst: Option<u32>,
    volumes_by_disk: &mut BTreeMap<u32, Vec<Value>>,
) -> Option<(u32, Value)> {
    let dh = open_device(dev_path, 0)?;
    let mut sdn: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
    let mut ret = 0u32;
    let sdn_ok = unsafe {
        DeviceIoControl(
            dh.0,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            (&mut sdn as *mut STORAGE_DEVICE_NUMBER).cast(),
            std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut ret,
            null_mut(),
        )
    };
    if sdn_ok == 0 || sdn.DeviceType != FILE_DEVICE_DISK {
        return None;
    }
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: 0, // StorageDeviceProperty
        QueryType: 0,
        AdditionalParameters: [0],
    };
    let mut desc_buf = vec![0u8; 2048];
    let mut desc_ret = 0u32;
    let desc_ok = unsafe {
        DeviceIoControl(
            dh.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast(),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            desc_buf.as_mut_ptr().cast(),
            desc_buf.len() as u32,
            &mut desc_ret,
            null_mut(),
        )
    };
    if desc_ok == 0 || (desc_ret as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }
    let desc: STORAGE_DEVICE_DESCRIPTOR =
        unsafe { std::ptr::read_unaligned(desc_buf.as_ptr().cast()) };
    let desc_slice = &desc_buf[..desc_ret as usize];
    let vendor = c_str(desc_slice, desc.VendorIdOffset);
    let product = c_str(desc_slice, desc.ProductIdOffset);
    let serial = c_str(desc_slice, desc.SerialNumberOffset);
    let model = if !vendor.is_empty()
        && !product
            .to_ascii_lowercase()
            .starts_with(&vendor.to_ascii_lowercase())
    {
        format!("{vendor} {product}")
    } else {
        product
    }
    .trim()
    .to_owned();
    let bus_type = desc.BusType;
    let mut disk_bytes = query_length_bytes(dh.0);
    let mut layout = query_layout(dh.0);
    let write_cache = query_write_cache(dh.0);
    let mut unique_ids = query_device_ids(dh.0);
    let probe_nvme = matches!(bus_type, 17 | 8 | 1 | 7);
    let (mut nvme_serial, mut nvme_model, nvme_ids) = if probe_nvme {
        query_nvme_identify(dh.0)
    } else {
        (None, None, Vec::new())
    };
    for id in nvme_ids {
        push_unique_id(&mut unique_ids, id);
    }
    let need_read_retry = disk_bytes.is_none()
        || layout.is_null()
        || (probe_nvme && nvme_serial.is_none() && nvme_model.is_none());
    if need_read_retry {
        if let Some(rh) = open_device(dev_path, GENERIC_READ) {
            if disk_bytes.is_none() {
                disk_bytes = query_length_bytes(rh.0);
            }
            if layout.is_null() {
                layout = query_layout(rh.0);
            }
            if probe_nvme && nvme_serial.is_none() && nvme_model.is_none() {
                let (sn, mn, ids) = query_nvme_identify(rh.0);
                nvme_serial = sn;
                nvme_model = mn;
                for id in ids {
                    push_unique_id(&mut unique_ids, id);
                }
            }
        }
    }
    let pcie = if bus_type == 17 {
        dev_inst.and_then(query_pcie_parent).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let usb_ids = if bus_type == 7 {
        query_usb_ids(dev_path, dev_inst)
    } else {
        crate::usb_bridge::parse_usb_vid_pid(dev_path)
    };
    let vols = volumes_by_disk
        .remove(&sdn.DeviceNumber)
        .unwrap_or_default();
    let entry = json!({
        "number": sdn.DeviceNumber,
        "serial": serial,
        "model": model,
        "nvme_serial": nvme_serial,
        "nvme_model": nvme_model,
        "unique_ids": unique_ids,
        "bus_type": bus_type,
        "usb_id": usb_ids.map(|(v, p)| format!("{v:04x}:{p:04x}")),
        "usb_vid": usb_ids.map(|(v, _)| format!("{v:04x}")),
        "usb_pid": usb_ids.map(|(_, p)| format!("{p:04x}")),
        "disk_bytes": disk_bytes,
        "volumes": vols,
        "pcie": pcie,
        "write_cache": write_cache,
        "layout": layout
    });
    Some((sdn.DeviceNumber, entry))
}

pub fn inventory(cancel: &AtomicBool) -> Result<Value, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(process::CANCELLED.into());
    }
    let mut volumes_by_disk: BTreeMap<u32, Vec<Value>> = BTreeMap::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = ((b'A' + i as u8) as char).to_string();
        let root_w = wide(&format!("{letter}:\\"));
        if !matches!(unsafe { GetDriveTypeW(root_w.as_ptr()) }, 2 | 3) {
            continue;
        }
        let mut label_buf = [0u16; 256];
        let mut fs_buf = [0u16; 64];
        let mut fs_flags = 0u32;
        let vol_ok = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                label_buf.as_mut_ptr(),
                label_buf.len() as u32,
                null_mut(),
                null_mut(),
                &mut fs_flags,
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        let compressed = if vol_ok != 0 {
            json!((fs_flags & 0x8000) != 0)
        } else {
            Value::Null
        };
        let label = if vol_ok != 0 {
            let s = utf16_z(&label_buf);
            if s.is_empty() {
                Value::Null
            } else {
                json!(s)
            }
        } else {
            Value::Null
        };
        let filesystem = if vol_ok != 0 {
            utf16_z(&fs_buf)
        } else {
            String::new()
        };
        let mut free_avail = 0u64;
        let mut total_bytes = 0u64;
        let mut total_free = 0u64;
        let sp_ok = unsafe {
            GetDiskFreeSpaceExW(
                root_w.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        let Some(vh) = open_device(&format!("\\\\.\\{letter}:"), 0) else {
            continue;
        };
        let Some((disk_num, _)) = query_volume_disk_extents(vh.0) else {
            continue;
        };
        volumes_by_disk.entry(disk_num).or_default().push(json!({
            "letter": letter,
            "label": label,
            "filesystem": filesystem,
            "compressed": compressed,
            "size_bytes": if sp_ok != 0 { json!(total_bytes) } else { Value::Null },
            "free_bytes": if sp_ok != 0 { json!(total_free) } else { Value::Null }
        }));
    }

    let dev_info = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            null(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if dev_info == -1isize || dev_info == 0 {
        return Err("Fiziksel disk arayüzleri listelenemedi.".into());
    }
    let _dev_info = OwnedDevInfo(dev_info);
    let mut disks = Vec::new();
    let mut seen_numbers = HashSet::new();
    let mut index = 0u32;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(process::CANCELLED.into());
        }
        let mut if_data: SP_DEVICE_INTERFACE_DATA = unsafe { std::mem::zeroed() };
        if_data.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        if unsafe {
            SetupDiEnumDeviceInterfaces(
                dev_info,
                null(),
                &GUID_DEVINTERFACE_DISK,
                index,
                &mut if_data,
            )
        } == 0
        {
            break;
        }
        index += 1;
        let mut req_size = 0u32;
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &if_data,
                null_mut(),
                0,
                &mut req_size,
                null_mut(),
            );
        }
        if req_size < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 {
            continue;
        }
        let mut detail_buf = vec![0u8; req_size as usize];
        let cb_size = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        detail_buf[0..4].copy_from_slice(&cb_size.to_ne_bytes());
        let mut dev_data: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
        dev_data.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
        if unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &if_data,
                detail_buf.as_mut_ptr().cast(),
                req_size,
                null_mut(),
                &mut dev_data,
            )
        } == 0
        {
            continue;
        }
        let path_off = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
        let u16_slice: Vec<u16> = detail_buf[path_off..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_ne_bytes(*c))
            .take_while(|&ch| ch != 0)
            .collect();
        let dev_path = String::from_utf16_lossy(&u16_slice);
        if let Some((num, entry)) =
            inspect_disk_device(&dev_path, Some(dev_data.DevInst), &mut volumes_by_disk)
        {
            if seen_numbers.insert(num) {
                disks.push(entry);
            }
        }
    }
    for n in 0..32u32 {
        if cancel.load(Ordering::SeqCst) {
            return Err(process::CANCELLED.into());
        }
        if seen_numbers.contains(&n) {
            continue;
        }
        if let Some((num, entry)) = inspect_disk_device(
            &format!("\\\\.\\PhysicalDrive{n}"),
            None,
            &mut volumes_by_disk,
        ) {
            if seen_numbers.insert(num) {
                disks.push(entry);
            }
        }
    }
    disks.sort_by_key(|d| d["number"].as_u64().unwrap_or(u64::MAX));

    let trim_val = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "DisableDeleteNotification",
    )
    .or_else(|| {
        read_reg_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
            "DisableDeleteNotify",
        )
    });
    let trim_enabled = trim_val.map(|v| v == 0);
    let mut pwr_caps: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
    let hiber_cap = unsafe { GetPwrCapabilities(&mut pwr_caps) };
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let hiber_path = PathBuf::from(format!("{sys_drive}\\hiberfil.sys"));
    let hiber_bytes = std::fs::metadata(&hiber_path).ok().map(|m| m.len());
    let hibernate_enabled = if hiber_cap {
        Some(pwr_caps.HiberFilePresent || hiber_bytes.is_some())
    } else {
        hiber_bytes.map(|_| true)
    };
    let sysmain_running = service_running("SysMain");
    let wsearch_running = service_running("WSearch");
    let pcie_aspm = read_aspm_ac();
    let autostart_enabled = reg_sz_exists(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "SSDSentinel",
    );
    let long_paths_enabled = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "LongPathsEnabled",
    )
    .map(|v| v != 0);
    let ntfs_8dot3_creation = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "NtfsDisable8dot3NameCreation",
    );
    let ntfs_last_access = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "NtfsDisableLastAccessUpdate",
    );
    let ntfs_memory_usage = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "NtfsMemoryUsage",
    );
    let ntfs_mft_zone = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "NtfsMftZoneReservation",
    );
    let ahci_lpm = read_ahci_lpm_ac();
    let disk_idle_timeout = read_disk_idle_timeout_ac();
    let dev_drive_supported = read_reg_sz(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        "CurrentBuildNumber",
    )
    .and_then(|s| s.trim().parse::<u32>().ok())
    .map(|build| build >= 22621);

    Ok(json!({
        "disks": disks,
        "trim_enabled": trim_enabled,
        "system_tuning": {
            "trim_enabled": trim_enabled,
            "hibernate_enabled": hibernate_enabled,
            "hiberfil_bytes": hiber_bytes,
            "sysmain_running": sysmain_running,
            "wsearch_running": wsearch_running,
            "pcie_aspm": pcie_aspm,
            "ahci_lpm": ahci_lpm,
            "disk_idle_timeout": disk_idle_timeout,
            "autostart_enabled": autostart_enabled,
            "long_paths_enabled": long_paths_enabled,
            "ntfs_8dot3_creation": ntfs_8dot3_creation,
            "ntfs_last_access": ntfs_last_access,
            "ntfs_memory_usage": ntfs_memory_usage,
            "ntfs_mft_zone": ntfs_mft_zone,
            "dev_drive_supported": dev_drive_supported
        },
        "error": null
    }))
}

pub fn performance(previous: &mut Value, cancel: &AtomicBool) -> Result<Value, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(process::CANCELLED.into());
    }
    let mut raw_disks = Vec::new();
    let mut out_disks = Vec::new();
    for n in 0..32u32 {
        let Some(h) = open_device(&format!("\\\\.\\PhysicalDrive{n}"), 0) else {
            continue;
        };
        let mut perf: DISK_PERFORMANCE = unsafe { std::mem::zeroed() };
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h.0,
                IOCTL_DISK_PERFORMANCE,
                null(),
                0,
                (&mut perf as *mut DISK_PERFORMANCE).cast(),
                std::mem::size_of::<DISK_PERFORMANCE>() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if ok == 0 || (ret as usize) < std::mem::size_of::<DISK_PERFORMANCE>() {
            continue;
        }
        let name = format!("{n}");
        let read_timer = json!({
            "ticks": perf.ReadTime.max(0).to_string(),
            "operations": perf.ReadCount.to_string(),
            "frequency": "10000000"
        });
        let write_timer = json!({
            "ticks": perf.WriteTime.max(0).to_string(),
            "operations": perf.WriteCount.to_string(),
            "frequency": "10000000"
        });
        let curr_raw = json!({
            "number": n,
            "name": name,
            "bytes_read": perf.BytesRead.max(0),
            "bytes_written": perf.BytesWritten.max(0),
            "read_count": perf.ReadCount,
            "write_count": perf.WriteCount,
            "idle_time": perf.IdleTime.max(0),
            "query_time": perf.QueryTime.max(0),
            "queue_length": perf.QueueDepth,
            "read_timer": read_timer,
            "write_timer": write_timer
        });
        let old = previous["disks"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["number"] == n);
        let (read_bps, write_bps, read_iops, write_iops, busy_percent, read_lat, write_lat) =
            if let Some(old) = old {
                let dq = perf
                    .QueryTime
                    .saturating_sub(old["query_time"].as_i64().unwrap_or(0));
                if dq > 0 {
                    let dt = dq as f64 / 10_000_000.0;
                    let dr = (perf.BytesRead as u64)
                        .saturating_sub(old["bytes_read"].as_u64().unwrap_or(0));
                    let dw = (perf.BytesWritten as u64)
                        .saturating_sub(old["bytes_written"].as_u64().unwrap_or(0));
                    let drc = perf
                        .ReadCount
                        .saturating_sub(old["read_count"].as_u64().unwrap_or(0) as u32);
                    let dwc = perf
                        .WriteCount
                        .saturating_sub(old["write_count"].as_u64().unwrap_or(0) as u32);
                    let di = (perf.IdleTime as u64)
                        .checked_sub(old["idle_time"].as_u64().unwrap_or(0))
                        .unwrap_or(dq as u64);
                    let busy = ((1.0 - (di as f64 / dq as f64)) * 100.0).clamp(0.0, 100.0);
                    (
                        dr as f64 / dt,
                        dw as f64 / dt,
                        f64::from(drc) / dt,
                        f64::from(dwc) / dt,
                        busy,
                        latency_ms(&old["read_timer"], &curr_raw["read_timer"]),
                        latency_ms(&old["write_timer"], &curr_raw["write_timer"]),
                    )
                } else {
                    (0.0, 0.0, 0.0, 0.0, 0.0, None, None)
                }
            } else {
                (0.0, 0.0, 0.0, 0.0, 0.0, None, None)
            };
        raw_disks.push(curr_raw);
        out_disks.push(json!({
            "number": n,
            "name": name,
            "read_bps": read_bps,
            "write_bps": write_bps,
            "read_iops": read_iops,
            "write_iops": write_iops,
            "read_latency_ms": read_lat,
            "write_latency_ms": write_lat,
            "busy_percent": busy_percent,
            "queue_length": perf.QueueDepth
        }));
    }
    *previous = json!({ "disks": raw_disks });
    Ok(json!({ "disks": out_disks, "error": null }))
}
