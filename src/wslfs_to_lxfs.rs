use std::path::Path;

use crate::distro::{Distro, FsType};
use crate::ea_parse::{EaOut, get_buffer, parse_ea};
use crate::lxfs::{EaLxattrbV1, LXATTRB, LXXATTR, LxfsParsed, LxxattrOut, make_dev};
use crate::ntfs_io::{delete_reparse_point, write_data, write_ea};
use crate::posix::StModeType;
use crate::wsl_file::{WslFile, WslFileAttributes};
use crate::wslfs::{LXUID, LXGID, LXMOD, LXDEV, WslfsParsed, WslfsReparseTag};

pub fn downgrade_distro(distro: &mut Distro) {
    if distro.fs_type.is_none() {
        print!("[ERROR] WSL distro: {} is WSL2", &distro.name);
        return;
    }
    if distro.fs_type == Some(FsType::Lxfs) {
        print!("[ERROR] WSL distro: {} is LxFs already", &distro.name);
        return;
    }
    for entry in walkdir::WalkDir::new(&distro.base_path.join("rootfs")) {
        if let Ok(entry) = entry {
            if let Ok(_) = downgrade_path(&entry.path()){
                println!("downgrade success: {}", entry.path().display());
            } else {
                println!("downgrade failed: {}", entry.path().display());
            }
        }
    }
    match distro.set_fs_type(Some(FsType::Lxfs)) {
        Ok(_) => println!("downgrade success, set {} fs_type(Version) to lxfs(1)", &distro.name),
        Err(err) => println!("downgrade fail, set {} fs_type(Version) failed: {}", &distro.name, err.message()),
    };
}

pub fn downgrade_path(real_path: &Path) -> std::io::Result<()> {
    let mut wsl_file = WslFile::open(&real_path, true)?;
    let ea_buffer = wsl_file.read_ea().unwrap_or(None);    
    let ea_parsed = ea_buffer.as_ref()
    .map(|ea_buffer| {
        parse_ea(&ea_buffer)
    });
    let wslfs = WslfsParsed::load(&wsl_file, &ea_parsed);
    let lxfs = LxfsParsed::load(&wsl_file, &ea_parsed);
    downgrade(&mut wsl_file, &wslfs, &lxfs);
    Ok(())
}

pub fn downgrade(wsl_file: &mut WslFile, wslfs: &WslfsParsed, lxfs: &LxfsParsed) {
    if lxfs.maybe() {
        println!("{} maybe lxfs already", unsafe { wsl_file.full_path.Buffer.display() });
        return;
    }
    let mut ea_to_remove = vec![
        LXUID.as_bytes(),        
        LXGID.as_bytes(),
        LXMOD.as_bytes(),
        LXDEV.as_bytes()
    ];

    let mut ea_out = EaOut::default();

    // 1. for all files, set LXATTRB
    let mut lxattrb = EaLxattrbV1::new(Some(&wsl_file.file_stat_info));

    lxattrb.st_uid = wslfs.get_uid().unwrap_or(0);
    lxattrb.st_gid = wslfs.get_gid().unwrap_or(0);
    lxattrb.st_mode = wslfs.get_mode().unwrap_or(0);

    let dev_major = wslfs.get_dev_major().unwrap_or(0);
    let dev_minor = wslfs.get_dev_minor().unwrap_or(0);
    lxattrb.st_rdev = make_dev(dev_major, dev_minor);

    ea_out.add(LXATTRB.as_bytes(), get_buffer(&lxattrb));

    // 2. for all files, set LXXATTR, from LX.*
    let mut lxxattr_out = LxxattrOut::default();
    for dot_ea in &wslfs.lx_dot_ea {
        ea_to_remove.push(&dot_ea.name_ea());
        lxxattr_out.add(&dot_ea.name(), &dot_ea.value());
    }
    ea_out.add(LXXATTR.as_bytes(), &lxxattr_out.buffer);

    // write EA
    for ea in ea_to_remove {
        ea_out.add(ea,"".as_bytes());
    }
    let _ = write_ea(wsl_file.file_handle, &ea_out.buffer);

    // 3. special files, remove sparse point
    if let Some(t) = wslfs.reparse_tag {
        if t != StModeType::UNKNOWN && t != StModeType::REG && t != StModeType::DIR {
            let _ = delete_reparse_point(wsl_file.file_handle, t.tag_id());
            wsl_file.reparse_tag = 0;
            let _ = wsl_file.reopen_to_write();
        }
    }

    // 4. symlink files, write file content
    if let Some(ref symlink) = wslfs.symlink {
        let _ = write_data(wsl_file.file_handle, symlink.as_bytes());
    }
}
