use std::ffi::c_void;
use std::mem::{offset_of, transmute};
use std::io::{Result};
use std::ptr::{addr_of};
use std::path::Path;
use std::os::windows::ffi::OsStrExt;

use windows::core::{HRESULT, PCWSTR};
use windows::Wdk::Foundation::{OBJECT_ATTRIBUTES};
use windows::Wdk::Storage::FileSystem::{
    RtlDosPathNameToNtPathName_U_WithStatus,
    NtOpenFile, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    NtQueryInformationFile, NtQueryInformationByName, FILE_INFORMATION_CLASS,    
    FileEaInformation, FILE_EA_INFORMATION,
    FileStandardInformation, FILE_STANDARD_INFORMATION,
    FileStatInformation, FILE_STAT_INFORMATION,
    FilePositionInformation, FILE_POSITION_INFORMATION,
    NtQueryEaFile,
    NtSetEaFile,
    NtReadFile,
    NtWriteFile,
    NtFsControlFile, REPARSE_DATA_BUFFER,
    NtSetInformationFile, FileEndOfFileInformation,
};
use windows::Wdk::System::SystemServices::{FILE_END_OF_FILE_INFORMATION};
use windows::Win32::Foundation::{
    HANDLE, NTSTATUS, UNICODE_STRING,
    STATUS_SUCCESS, STATUS_BUFFER_OVERFLOW, STATUS_IO_REPARSE_TAG_NOT_HANDLED, STATUS_REPARSE_POINT_ENCOUNTERED,
    OBJ_CASE_INSENSITIVE, OBJ_IGNORE_IMPERSONATED_DEVICEMAP,
};
use windows::Win32::System::IO::{IO_STATUS_BLOCK};
use windows::Win32::System::Ioctl::{FSCTL_DELETE_REPARSE_POINT, FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
use windows::Win32::Storage::FileSystem::{
    REPARSE_GUID_DATA_BUFFER,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

pub trait ToIoError {
    fn to_io_error(self) -> std::io::Error;
}
impl ToIoError for HRESULT {
    fn to_io_error(self) -> std::io::Error {
        Into::<windows::core::Error>::into(self).into()
    }
}
impl ToIoError for NTSTATUS {
    fn to_io_error(self) -> std::io::Error {
        Into::<windows::core::Error>::into(self).into()
    }
}

pub fn to_nt_path(path: impl AsRef<Path>) -> Result<UNICODE_STRING> {
    let path_u16: Vec<u16> = path.as_ref().as_os_str().encode_wide().chain([0u16]).collect();
    let mut full_path = UNICODE_STRING::default();
    let nt_status = unsafe { RtlDosPathNameToNtPathName_U_WithStatus(
        PCWSTR(path_u16.as_ptr()),
        &mut full_path as *mut _,
        None,
        None,
    ) };
    if nt_status.is_err() {
        println!("[ERROR] RtlDosPathNameToNtPathName_U_WithStatus: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    return Ok(full_path);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFileType {
    Normal,
    ReparsePoint,
}

pub fn open_file(file_path: &UNICODE_STRING, writable: bool) -> Result<(HANDLE, OpenFileType)> {
    let mut isb = IO_STATUS_BLOCK::default();
    let mut oa = OBJECT_ATTRIBUTES::default();
    oa.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
    oa.ObjectName = file_path as *const _;
    // donot use OBJ_DONT_REPARSE as it will stop at C:
    oa.Attributes = OBJ_CASE_INSENSITIVE | OBJ_IGNORE_IMPERSONATED_DEVICEMAP;

    let desire_access = if writable {
         // includes the required FILE_READ_EA and FILE_WRITE_EA access_mask!
        FILE_GENERIC_READ | FILE_GENERIC_WRITE
    } else {
         // includes the required FILE_READ_EA access_mask!
        FILE_GENERIC_READ
    };
    let share_access = if writable {
        FILE_SHARE_READ | FILE_SHARE_WRITE
    } else {
        FILE_SHARE_READ
    };
    let mut file_handle = HANDLE::default();
    let nt_status = unsafe { NtOpenFile(
        &mut file_handle,
        desire_access.0,
        &mut oa,
        &mut isb,
        share_access.0,
        FILE_SYNCHRONOUS_IO_NONALERT.0,
    ) };
    if nt_status.is_err() {
        if nt_status == STATUS_IO_REPARSE_TAG_NOT_HANDLED || nt_status == STATUS_REPARSE_POINT_ENCOUNTERED {
            let nt_status = unsafe { NtOpenFile(
                &mut file_handle,
                desire_access.0,
                &mut oa,
                &mut isb,
                share_access.0,
                FILE_SYNCHRONOUS_IO_NONALERT.0 | FILE_OPEN_REPARSE_POINT.0
            )};
            if nt_status.is_err() {
                println!("[ERROR] NtOpenFile: {:#x} {}, open as REPARSE_POINT", nt_status.0, nt_status.to_hresult().message());
                //println!("{}", error_msg_ntdll(nt_status.0 as u32).unwrap());
                return Err(nt_status.to_io_error());
            }
            return Ok((file_handle, OpenFileType::ReparsePoint));
        } else {
            println!("[ERROR] NtOpenFile: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
            return Err(nt_status.to_io_error());
        }
    }
    return Ok((file_handle, OpenFileType::Normal));
}

/// `NtQueryEaFile` can read known EA's, but there are 'LX.LINUX.ATTR.*', so we'd read all.
pub fn read_ea_all(file_handle: HANDLE) -> Result<Option<Vec<u8>>> {
    let ea_info = query_file_ea_information(file_handle)?;
    if ea_info.EaSize == 0 {
        return Ok(None);
    }

    let mut buf = vec![0u8; ea_info.EaSize as usize];
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtQueryEaFile(
        file_handle,
        &mut isb,
        transmute(buf.as_mut_ptr()),
        ea_info.EaSize,
        false, // read all ea entries to buffer
        None,
        0,
        None,
        true,
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtQueryEaFile: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }

    return Ok(Some(buf));
}

/// It's safe to save only changed EA's.
pub fn write_ea(file_handle: HANDLE, buf: &[u8]) -> Result<()> {
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtSetEaFile(
        file_handle,
        transmute(&mut isb),
        transmute(buf.as_ptr()),
        buf.len() as u32,
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtSetEaFile: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    Ok(())
}

fn read_reparse_point_inner(file_handle: HANDLE, out_buf: &mut [u8]) -> (NTSTATUS, usize) {
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtFsControlFile(
        file_handle,
        None, None, None,
        &mut isb as *mut _,
        FSCTL_GET_REPARSE_POINT,
        None,
        0,
        Some(out_buf.as_mut_ptr() as *mut c_void),
        out_buf.len() as u32,
    ) };
    return (nt_status, isb.Information);
}

pub fn read_reparse_point(file_handle: HANDLE) -> Result<Vec<u8>> {
    // a reasonable init buf size 64
    const BUF_SIZE_INIT: usize = 64;
    const _: () = assert!(BUF_SIZE_INIT >= size_of::<REPARSE_DATA_BUFFER>());
    const _: () = assert!(BUF_SIZE_INIT >= size_of::<REPARSE_GUID_DATA_BUFFER>());

    let mut buf = vec![0; BUF_SIZE_INIT];
    let (mut nt_status, mut bytes_returned) = read_reparse_point_inner(file_handle, &mut buf);
    if nt_status == STATUS_BUFFER_OVERFLOW {
        // retry with new buf
        let reparse_buf = buf.as_ptr() as *const REPARSE_GUID_DATA_BUFFER;
        // larger than need in most case
        let reparse_data_len = unsafe { *reparse_buf }.ReparseDataLength as usize;
        let buf_size = size_of::<REPARSE_GUID_DATA_BUFFER>() + reparse_data_len;
        //let buf_size = offset_of!(REPARSE_GUID_DATA_BUFFER, ReparseGuid) + reparse_data_len; // actual
        buf = vec![0; buf_size];
        (nt_status, bytes_returned) = read_reparse_point_inner(file_handle, &mut buf);
    }
    if nt_status != STATUS_SUCCESS {
        println!("[ERROR] NtFsControlFile: {:#x} {}, cannot read symlink in reparse point", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    buf.truncate(bytes_returned);
    return Ok(buf);
}

pub fn write_reparse_point(file_handle: HANDLE, buf: &[u8]) -> Result<()> {
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtFsControlFile(
        file_handle,
        None, None, None,
        &mut isb as *mut _,
        FSCTL_SET_REPARSE_POINT,
        Some(buf.as_ptr() as *const c_void),
        buf.len() as u32,
        None,
        0,
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtFsControlFile: {:#x} {}, cannot write symlink in reparse point", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    Ok(())
}

pub fn delete_reparse_point(file_handle: HANDLE, tag: u32) -> Result<()> {
    let mut buf = REPARSE_DATA_BUFFER::default();
    buf.ReparseTag = tag;
    buf.ReparseDataLength = 0;
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtFsControlFile(
        file_handle,
        None, None, None,
        &mut isb as *mut _,
        FSCTL_DELETE_REPARSE_POINT,
        Some(addr_of!(buf) as *const c_void),
        offset_of!(REPARSE_DATA_BUFFER, Anonymous) as u32,
        None,
        0,
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtFsControlFile: {:#x} {}, cannot delete symlink in reparse point", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    Ok(())
}

pub fn read_data(file_handle: HANDLE) -> Result<Vec<u8>> {
    let fsi = query_file_standard_information(file_handle)?;
    let filesize = fsi.EndOfFile;
    if filesize == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0; filesize as usize];
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtReadFile(
        file_handle,
        None, None, None,
        &mut isb as *mut _,
        buf.as_mut_ptr() as *mut c_void,
        buf.len() as u32,
        Some(&0),
        None,
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtReadFile: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    buf.truncate(isb.Information as usize);
    return Ok(buf);
}

pub fn write_data(file_handle: HANDLE, buf: &[u8]) -> Result<()> {
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtWriteFile(
        file_handle,
        None, None, None,
        &mut isb as *mut _,
        buf.as_ptr() as *const c_void,
        buf.len() as u32,
        Some(&0),
        None,
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtWriteFile: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    return Ok(());
}

pub fn query_file_ea_information(file_handle: HANDLE) -> Result<FILE_EA_INFORMATION> {
    query_information_file::<{FileEaInformation.0}, _>(file_handle)
}

pub fn query_file_standard_information(file_handle: HANDLE) -> Result<FILE_STANDARD_INFORMATION> {
    query_information_file::<{FileStandardInformation.0}, _>(file_handle)
}

pub fn query_file_position(file_handle: HANDLE) -> Result<FILE_POSITION_INFORMATION> {
    query_information_file::<{FilePositionInformation.0}, _>(file_handle)
}

/// Query file info for an openned file
pub fn query_information_file<const FIC: i32, FileInfo: Default>(file_handle: HANDLE) -> Result<FileInfo> {
    let mut isb = IO_STATUS_BLOCK::default();
    let mut fbi = FileInfo::default();
    let nt_status = unsafe { NtQueryInformationFile(
        file_handle,
        &mut isb,
        transmute(&mut fbi),
        size_of_val(&fbi) as u32,
        FILE_INFORMATION_CLASS(FIC),
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtQueryInformationFile: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    Ok(fbi)
}

pub fn query_file_stat_information(file_path: &UNICODE_STRING) -> Result<FILE_STAT_INFORMATION> {
    query_information_by_name::<{FileStatInformation.0}, _>(file_path)
}

/// Query file info without opening the file,
/// support `FileStatInformation`, `FileStatLxInformation`, `FileCaseSensitiveInformation`, `FileStatBasicInformation`
pub fn query_information_by_name<const FIC: i32, FileInfo: Default>(file_path: &UNICODE_STRING) -> Result<FileInfo> {
    let mut isb = IO_STATUS_BLOCK::default();
    let mut oa = OBJECT_ATTRIBUTES::default();
    oa.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
    oa.ObjectName = file_path as *const _;
    // donot use OBJ_DONT_REPARSE as it will stop at C:
    oa.Attributes = OBJ_CASE_INSENSITIVE | OBJ_IGNORE_IMPERSONATED_DEVICEMAP;

    let mut fbi = FileInfo::default();
    let nt_status = unsafe { NtQueryInformationByName(
        &oa as *const _,
        &mut isb,
        transmute(&mut fbi),
        size_of_val(&fbi) as u32,
        FILE_INFORMATION_CLASS(FIC),
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtQueryInformationByName: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    Ok(fbi)
}

pub fn truncate_file(file_handle: HANDLE, size: i64) -> Result<()> {
    let mut eof_info = FILE_END_OF_FILE_INFORMATION::default();
    eof_info.EndOfFile = size;
    set_information_file::<{FileEndOfFileInformation.0}, _>(file_handle, eof_info)?;
    return Ok(());
}

pub fn set_file_position(file_handle: HANDLE, size: i64) -> Result<()> {
    let mut eof_info = FILE_POSITION_INFORMATION::default();
    eof_info.CurrentByteOffset = size;
    set_information_file::<{FilePositionInformation.0}, _>(file_handle, eof_info)?;
    return Ok(());
}

pub fn set_information_file<const FIC: i32, FileInfo>(file_handle: HANDLE, fi: FileInfo) -> Result<()> {
    let mut isb = IO_STATUS_BLOCK::default();
    let nt_status = unsafe { NtSetInformationFile(
        file_handle,
        &mut isb,
        &fi as *const _ as *const c_void,
        size_of_val(&fi) as u32,
        FILE_INFORMATION_CLASS(FIC),
    ) };
    if nt_status.is_err() {
        println!("[ERROR] NtSetInformationFile: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        return Err(nt_status.to_io_error());
    }
    Ok(())
}
