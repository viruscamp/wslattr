use std::ops::Deref;
use std::path::Path;

use crate::distro::{Distro, FsType};
use crate::ea_parse::{EaOut, get_buffer, parse_ea};
use crate::lxfs::{EaLxattrbV1, LXATTRB, LXXATTR, LxfsParsed, dev_major, dev_minor};
use crate::ntfs_io::{truncate_file, write_ea};
use crate::posix::StModeType;
use crate::wsl_file::{WslFile, WslFileAttributes};
use crate::wslfs::{LX_DOT, LXDEV, LXEA, LXGID, LXMOD, LXUID, Lxdev, WslfsParsed, set_wslfs_reparse_point};

pub fn upgrade_distro(distro: &mut Distro) {
    if distro.fs_type.is_none() {
        print!("[ERROR] WSL distro: {} is WSL2", &distro.name);
        return;
    }
    if distro.fs_type == Some(FsType::Wslfs) {
        print!("[ERROR] WSL distro: {} is WslFs already", &distro.name);
        return;
    }
    for entry in walkdir::WalkDir::new(&distro.base_path.join("rootfs")) {
        if let Ok(entry) = entry {
            if let Ok(_) = upgrade_path(&entry.path()){
                println!("upgrade success: {}", entry.path().display());
            } else {
                println!("upgrade failed: {}", entry.path().display());
            }
        }
    }
    match distro.set_fs_type(Some(FsType::Wslfs)) {
        Ok(_) => println!("upgrade success, set {} fs_type(Version) to wslfs(2)", &distro.name),
        Err(err) => println!("upgrade fail, set {} fs_type(Version) failed: {}", &distro.name, err.message()),
    };
}

pub fn upgrade_path(real_path: &Path) -> std::io::Result<()> {
    let mut wsl_file = WslFile::open(&real_path, true)?;
    let ea_buffer = wsl_file.read_ea().unwrap_or(None);    
    let ea_parsed = ea_buffer.as_ref()
    .map(|ea_buffer| {
        parse_ea(&ea_buffer)
    });
    let wslfs = WslfsParsed::load(&wsl_file, &ea_parsed);
    let lxfs = LxfsParsed::load(&wsl_file, &ea_parsed);
    upgrade(&mut wsl_file, &wslfs, &lxfs);
    Ok(())
}

pub fn upgrade(wsl_file: &mut WslFile, wslfs: &WslfsParsed, lxfs: &LxfsParsed) {
    if wslfs.maybe() {
        println!("{} maybe wslfs already", unsafe { wsl_file.full_path.Buffer.display() });
        return;
    }
    let ea_to_remove = vec![
        LXATTRB.as_bytes(),        
        LXXATTR.as_bytes(),
    ];

    let mut ea_out = EaOut::default();

    // 1. for all files, set LXUID, LXGID, LXMOD
    let lxattrb_default = EaLxattrbV1::new(Some(&wsl_file.file_stat_info));
    let lxattrb = lxfs.lxattrb.as_deref().unwrap_or(&lxattrb_default);

    ea_out.add(LXUID.as_bytes(), get_buffer(&lxattrb.st_uid));
    ea_out.add(LXGID.as_bytes(), get_buffer(&lxattrb.st_gid));
    ea_out.add(LXMOD.as_bytes(), get_buffer(&lxattrb.st_mode));

    // 2. set LXDEV for c/b file
    let mode_type = StModeType::from_mode(lxattrb.st_mode);
    if mode_type == StModeType::CHR || mode_type == StModeType::BLK {
        let lxdev = Lxdev {
            major: dev_major(lxattrb.st_rdev),
            minor: dev_minor(lxattrb.st_rdev),
        };
        ea_out.add(LXDEV.as_bytes(), get_buffer(&lxdev));
    }

    fn join<T: Clone>(a: &[T], b: &[T]) -> Vec<T> {
        a.iter().chain(b).cloned().collect()
    }

    // 3. for all files, set LX.*, from LXXATTR
    if let Some(ref lxxattr) = lxfs.lxxattr {
        for attr in lxxattr {
            let name = attr.name.deref();
            let value = match attr.value {
                Some(ref v) => v.deref(),
                None => &[],
            };
            let name_bytes = join(LX_DOT.as_bytes(), name);
            let value_bytes = join(LXEA, value);            
            ea_out.add(&name_bytes, &value_bytes);
        }
    }

    // write EA
    for ea in ea_to_remove {
        ea_out.add(ea, "".as_bytes());
    }
    let _ = write_ea(wsl_file.file_handle, &ea_out.buffer);

    // 4. special files, clear contents, and set sparse point
    if mode_type != StModeType::UNKNOWN && mode_type != StModeType::REG && mode_type != StModeType::DIR {
        let symlink = if mode_type == StModeType::LNK {
            // 4.1. symlink files
            lxfs.symlink.as_ref().map(|x| x.as_str())
        } else {
            None
        };
        let _ = truncate_file(wsl_file.file_handle, 0);
        let _ = unsafe { set_wslfs_reparse_point(wsl_file, mode_type, symlink) };
    }
}
