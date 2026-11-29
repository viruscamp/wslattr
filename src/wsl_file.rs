use std::io::{Result};
use std::path::Path;


use windows::Wdk::Foundation::{NtClose};
use windows::Wdk::Storage::FileSystem::{FILE_STAT_INFORMATION};
use windows::Win32::Foundation::{HANDLE, UNICODE_STRING};
use windows::Win32::System::WindowsProgramming::{RtlFreeUnicodeString};

use crate::distro::FsType;
use crate::ntfs_io::{to_nt_path, open_file, query_file_stat_information, read_ea_all};

pub trait WslFileAttributes<'a> {
    fn fs_type(&self) -> FsType;

    fn fmt(&self, f: &mut dyn std::io::Write, distro: Option<&crate::distro::Distro>) -> std::io::Result<()>;

    fn maybe(&self) -> bool;

    fn get_uid(&self) -> Option<u32>;
    fn get_gid(&self) -> Option<u32>;
    fn get_mode(&self) -> Option<u32>;
    fn get_dev_major(&self) -> Option<u32>;
    fn get_dev_minor(&self) -> Option<u32>;

    fn set_uid(&mut self, uid: u32);
    fn set_gid(&mut self, gid: u32);
    fn set_mode(&mut self, mode: u32);
    fn set_dev_major(&mut self, dev_major: u32);
    fn set_dev_minor(&mut self, dev_minor: u32);

    fn set_attr(&mut self, name: &str, value: &[u8]);
    fn rm_attr(&mut self, name: &str);

    fn save(&mut self, wsl_file: &mut WslFile) -> std::io::Result<()> ;
}

#[derive(Default)]
pub struct WslFile {
    pub full_path: UNICODE_STRING,
    pub file_handle: HANDLE,
    pub writable: bool,
    pub reparse_tag: u32, // zero means inexists
    pub file_stat_info: FILE_STAT_INFORMATION,
}

impl WslFile {    
    pub fn open(path: &Path, writable: bool) -> Result<WslFile> {
        let mut wsl_file = WslFile::default();
        wsl_file.full_path = to_nt_path(path)?;

        wsl_file.file_stat_info = query_file_stat_information(&wsl_file.full_path)?;
        wsl_file.reparse_tag = wsl_file.file_stat_info.ReparseTag;

        let (file_handle, _) = open_file(&wsl_file.full_path, writable)?;
        wsl_file.file_handle = file_handle;

        wsl_file.writable = writable;

        return Ok(wsl_file);
    }

    pub fn close(&mut self) {
        if self.file_handle.is_invalid() { return; }
        let nt_status = unsafe { NtClose(self.file_handle) };
        if nt_status.is_err() {
            println!("[ERROR] NtClose: {:#x} {}", nt_status.0, nt_status.to_hresult().message());
        }
        self.file_handle = HANDLE::default();
    }

    pub fn reopen_to_write(&mut self) -> Result<()> {
        self.close();
        let (file_handle, _) = open_file(&mut self.full_path, true)?;
        self.file_handle = file_handle;
        self.writable = true;
        Ok(())
    }

    pub fn read_ea(&self) -> Result<Option<Vec<u8>>> {
        read_ea_all(self.file_handle)
    }
}

impl<'a> Drop for WslFile {
    fn drop(&mut self) {
        if !self.full_path.Buffer.is_null() {
            unsafe { RtlFreeUnicodeString(&mut self.full_path as *mut _) };
        }
        self.close();
    }
}

