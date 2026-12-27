//! Real Linux VFS provider (`#[cfg(target_os = "linux")]`) with FUSE-bypass
//! (`/sdcard` -> `/data/media/0` when `uid=0`), SELinux `security.selinux` xattr
//! preservation, and strict path containment.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::erofs_vrw::EROFS_VRW_BACKING_DIR;
use crate::uri::{VfsScheme, VfsUri};
use crate::vfs::{VfsEntry, VfsProvider};

const SELINUX_XATTR_NAME: &[u8] = b"security.selinux\0";

/// Resolves a `VfsUri` to a concrete Linux filesystem path, applying FUSE-bypass
/// (`/storage/emulated/0` / `/sdcard` -> `/data/media/0`) when `is_root` is true.
pub fn resolve_linux_vfs_path(uri: &VfsUri, is_root: bool) -> Result<PathBuf, String> {
    let base = match uri.scheme {
        VfsScheme::User => {
            if is_root && Path::new("/data/media/0").is_dir() {
                Path::new("/data/media/0")
            } else if Path::new("/storage/emulated/0").is_dir() {
                Path::new("/storage/emulated/0")
            } else {
                Path::new(".")
            }
        }
        VfsScheme::Android => {
            if is_root && Path::new("/data/media/0/Android").is_dir() {
                Path::new("/data/media/0/Android")
            } else if Path::new("/storage/emulated/0/Android").is_dir() {
                Path::new("/storage/emulated/0/Android")
            } else if Path::new("/data/data").is_dir() {
                Path::new("/data/data")
            } else {
                Path::new(".")
            }
        }
        VfsScheme::System => {
            if Path::new(EROFS_VRW_BACKING_DIR).is_dir() {
                Path::new(EROFS_VRW_BACKING_DIR)
            } else {
                Path::new("/system")
            }
        }
        VfsScheme::Linux => Path::new("/data/adb/aura/linux"),
        VfsScheme::Usb => Path::new("/mnt/media_rw"),
        other => {
            return Err(format!(
                "scheme '{}://' requires remote backend client",
                other.as_str()
            ));
        }
    };

    let rel = uri.path.trim_start_matches('/');
    let mut resolved = base.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(p) => resolved.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal rejected in URI: {}", uri.path));
            }
        }
    }
    Ok(resolved)
}

/// Reads `security.selinux` extended attribute without following symlinks.
pub fn read_selinux_xattr(path: &Path) -> Option<String> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf = [0u8; 256];
    let rc = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            SELINUX_XATTR_NAME.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if rc <= 0 {
        return None;
    }
    let slice = &buf[..(rc as usize).min(buf.len())];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8(slice[..end].to_vec()).ok()
}

/// Writes `security.selinux` extended attribute without following symlinks.
pub fn write_selinux_xattr(path: &Path, ctx: &str) -> Result<(), String> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let mut val = ctx.as_bytes().to_vec();
    if !val.ends_with(&[0]) {
        val.push(0);
    }
    let rc = unsafe {
        libc::lsetxattr(
            c_path.as_ptr(),
            SELINUX_XATTR_NAME.as_ptr() as *const libc::c_char,
            val.as_ptr() as *const libc::c_void,
            val.len(),
            0,
        )
    };
    if rc < 0 {
        return Err(format!(
            "lsetxattr security.selinux on {} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Real Linux filesystem VFS adapter.
#[derive(Debug, Clone)]
pub struct LinuxVfsProvider {
    is_root: bool,
    root_override: Option<PathBuf>,
}

impl Default for LinuxVfsProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxVfsProvider {
    pub fn new() -> Self {
        let is_root = unsafe { libc::geteuid() } == 0;
        Self {
            is_root,
            root_override: None,
        }
    }

    pub fn with_root_override(root: PathBuf) -> Self {
        Self {
            is_root: false,
            root_override: Some(root),
        }
    }

    fn resolve(&self, uri: &VfsUri) -> Result<PathBuf, String> {
        if let Some(ref base) = self.root_override {
            let rel = uri.path.trim_start_matches('/');
            let mut out = base.clone();
            for comp in Path::new(rel).components() {
                match comp {
                    Component::Normal(p) => out.push(p),
                    Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(format!("path traversal rejected in URI: {}", uri.path));
                    }
                }
            }
            return Ok(out);
        }
        resolve_linux_vfs_path(uri, self.is_root)
    }
}

impl VfsProvider for LinuxVfsProvider {
    fn list_dir(&self, uri: &VfsUri) -> Result<Vec<VfsEntry>, String> {
        let dir = self.resolve(uri)?;
        let rd = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let mut entries = Vec::new();
        for item in rd.flatten() {
            let path = item.path();
            let meta =
                fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
            entries.push(VfsEntry {
                name: item.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                size_bytes: meta.len(),
                mode: meta.mode() & 0o7777,
                selinux_ctx: read_selinux_xattr(&path),
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn read_bytes(&self, uri: &VfsUri) -> Result<Vec<u8>, String> {
        let path = self.resolve(uri)?;
        fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))
    }

    fn write_bytes(&mut self, uri: &VfsUri, data: &[u8]) -> Result<(), String> {
        let path = self.resolve(uri)?;
        let old_ctx = read_selinux_xattr(&path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(&path, data).map_err(|e| format!("write {}: {e}", path.display()))?;
        if let Some(ctx) = old_ctx {
            let _ = write_selinux_xattr(&path, &ctx);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_vfs_lists_reads_writes_and_blocks_traversal() {
        let dir = std::env::temp_dir().join(format!("aura-lvfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut vfs = LinuxVfsProvider::with_root_override(dir.clone());
        let file_uri = VfsUri::parse("user://hello.txt").unwrap();
        vfs.write_bytes(&file_uri, b"AURA_VFS_OK").unwrap();
        assert_eq!(vfs.read_bytes(&file_uri).unwrap(), b"AURA_VFS_OK");
        let list = vfs.list_dir(&VfsUri::parse("user://").unwrap()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "hello.txt");

        assert!(VfsUri::parse("user://../etc/passwd").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
