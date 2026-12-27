use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::RwLock;

use crate::error::{RootError, RootResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.status == 0
    }

    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn err(status: i32, stderr: impl Into<String>) -> Self {
        Self {
            status,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> RootResult<CommandOutput>;
}

pub trait FsOps: Send + Sync {
    fn read_bytes(&self, path: &Path) -> RootResult<Vec<u8>>;
    fn read_to_string(&self, path: &Path) -> RootResult<String>;
    fn write_bytes(&self, path: &Path, data: &[u8]) -> RootResult<()>;
    fn write_string(&self, path: &Path, data: &str) -> RootResult<()>;
    fn exists(&self, path: &Path) -> bool;
    fn is_file(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn create_dir_all(&self, path: &Path) -> RootResult<()>;
    fn remove_file(&self, path: &Path) -> RootResult<()>;
    fn remove_dir_all(&self, path: &Path) -> RootResult<()>;
    fn read_dir_names(&self, path: &Path) -> RootResult<Vec<String>>;
    fn set_permissions_mode(&self, path: &Path, mode: u32) -> RootResult<()>;
    fn get_permissions_mode(&self, path: &Path) -> RootResult<u32>;
    fn rename_path(&self, from: &Path, to: &Path) -> RootResult<()>;
    fn sync_file(&self, path: &Path) -> RootResult<()>;
    /// Appends a UTF-8 line (with trailing newline) in append mode and calls `sync_data()`.
    fn append_line_synced(&self, path: &Path, line: &str) -> RootResult<()>;
    /// Reads `len` bytes starting at `offset` (safe for block devices like `misc`).
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> RootResult<Vec<u8>>;
    /// Writes `data` in place at `offset` without truncating and calls `sync_data()`.
    fn write_at(&self, path: &Path, offset: u64, data: &[u8]) -> RootResult<()>;
}

pub trait SysEnv: CommandRunner + FsOps {}
impl<T: CommandRunner + FsOps + ?Sized> SysEnv for T {}

/// Real OS implementation for Android / Linux / host execution.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSys;

impl CommandRunner for RealSys {
    fn run(&self, program: &str, args: &[&str]) -> RootResult<CommandOutput> {
        let out = Command::new(program).args(args).output()?;
        Ok(CommandOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

impl FsOps for RealSys {
    fn read_bytes(&self, path: &Path) -> RootResult<Vec<u8>> {
        Ok(fs::read(path)?)
    }

    fn read_to_string(&self, path: &Path) -> RootResult<String> {
        Ok(fs::read_to_string(path)?)
    }

    fn write_bytes(&self, path: &Path, data: &[u8]) -> RootResult<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, data)?;
        Ok(())
    }

    fn write_string(&self, path: &Path, data: &str) -> RootResult<()> {
        self.write_bytes(path, data.as_bytes())
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn create_dir_all(&self, path: &Path) -> RootResult<()> {
        Ok(fs::create_dir_all(path)?)
    }

    fn remove_file(&self, path: &Path) -> RootResult<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(RootError::Io(e)),
        }
    }

    fn remove_dir_all(&self, path: &Path) -> RootResult<()> {
        match fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(RootError::Io(e)),
        }
    }

    fn read_dir_names(&self, path: &Path) -> RootResult<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    fn set_permissions_mode(&self, path: &Path, mode: u32) -> RootResult<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(mode);
            fs::set_permissions(path, perms)?;
        }
        #[cfg(not(unix))]
        {
            let _ = (path, mode);
        }
        Ok(())
    }

    fn get_permissions_mode(&self, path: &Path) -> RootResult<u32> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(path)?;
            Ok(meta.permissions().mode() & 0o7777)
        }
        #[cfg(not(unix))]
        {
            if !path.exists() {
                return Err(RootError::NotFound(path.display().to_string()));
            }
            Ok(0o644)
        }
    }

    fn rename_path(&self, from: &Path, to: &Path) -> RootResult<()> {
        if let Some(parent) = to.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::rename(from, to)?;
        Ok(())
    }

    fn sync_file(&self, path: &Path) -> RootResult<()> {
        fs::File::open(path)?.sync_all()?;
        Ok(())
    }

    fn append_line_synced(&self, path: &Path, line: &str) -> RootResult<()> {
        use std::io::Write;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        file.write_all(line.as_bytes())?;
        if !line.ends_with('\n') {
            file.write_all(b"\n")?;
        }
        file.sync_data()?;
        Ok(())
    }

    fn read_at(&self, path: &Path, offset: u64, len: usize) -> RootResult<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = fs::File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn write_at(&self, path: &Path, offset: u64, data: &[u8]) -> RootResult<()> {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        file.sync_data()?;
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MockState {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    modes: BTreeMap<String, u32>,
    commands: BTreeMap<(String, Vec<String>), CommandOutput>,
    invocations: Vec<(String, Vec<String>)>,
}

type MockCmdHandler = Box<dyn Fn(&MockSys, &str, &[&str]) -> Option<CommandOutput> + Send + Sync>;

/// Deterministic in-memory filesystem & command runner for cross-platform tests.
#[derive(Default)]
pub struct MockSys {
    state: RwLock<MockState>,
    handler: RwLock<Option<MockCmdHandler>>,
}

impl std::fmt::Debug for MockSys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_handler = self.handler.read().map(|h| h.is_some()).unwrap_or(false);
        f.debug_struct("MockSys")
            .field("state", &self.state)
            .field("has_handler", &has_handler)
            .finish()
    }
}

impl MockSys {
    pub fn new() -> Self {
        let sys = Self::default();
        sys.ensure_dir_locked("/");
        sys
    }

    fn normalize(path: &Path) -> String {
        let raw = path.to_string_lossy().replace('\\', "/");
        let mut parts = Vec::new();
        let leading_slash = raw.starts_with('/');
        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                parts.pop();
            } else {
                parts.push(seg);
            }
        }
        if parts.is_empty() {
            if leading_slash {
                "/".to_string()
            } else {
                ".".to_string()
            }
        } else if leading_slash {
            format!("/{}", parts.join("/"))
        } else {
            parts.join("/")
        }
    }

    fn ensure_dir_locked(&self, norm: &str) {
        let mut state = self.state.write().expect("mock lock poisoned");
        Self::insert_dir_ancestors(&mut state.dirs, norm);
    }

    fn insert_dir_ancestors(dirs: &mut BTreeSet<String>, norm: &str) {
        dirs.insert("/".to_string());
        if norm == "/" || norm == "." {
            return;
        }
        let mut cur = if norm.starts_with('/') {
            String::new()
        } else {
            String::from(".")
        };
        for seg in norm.trim_start_matches('/').split('/') {
            if seg.is_empty() {
                continue;
            }
            if cur.is_empty() {
                cur = format!("/{seg}");
            } else if cur == "." {
                cur = seg.to_string();
            } else {
                cur = format!("{cur}/{seg}");
            }
            dirs.insert(cur.clone());
        }
    }

    pub fn with_file(self, path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> Self {
        let _ = self.write_bytes(path.as_ref(), data.as_ref());
        self
    }

    pub fn with_dir(self, path: impl AsRef<Path>) -> Self {
        let _ = self.create_dir_all(path.as_ref());
        self
    }

    pub fn with_mode(self, path: impl AsRef<Path>, mode: u32) -> Self {
        let _ = self.set_permissions_mode(path.as_ref(), mode);
        self
    }

    pub fn with_command(
        self,
        program: impl Into<String>,
        args: &[&str],
        output: CommandOutput,
    ) -> Self {
        self.set_command(program, args, output);
        self
    }

    pub fn set_command(&self, program: impl Into<String>, args: &[&str], output: CommandOutput) {
        let mut state = self.state.write().expect("mock lock poisoned");
        let key = (
            program.into(),
            args.iter().map(|s| (*s).to_string()).collect(),
        );
        state.commands.insert(key, output);
    }

    pub fn with_command_handler<F>(self, f: F) -> Self
    where
        F: Fn(&MockSys, &str, &[&str]) -> Option<CommandOutput> + Send + Sync + 'static,
    {
        self.set_command_handler(f);
        self
    }

    pub fn set_command_handler<F>(&self, f: F)
    where
        F: Fn(&MockSys, &str, &[&str]) -> Option<CommandOutput> + Send + Sync + 'static,
    {
        let mut guard = self.handler.write().expect("mock handler lock poisoned");
        *guard = Some(Box::new(f));
    }

    pub fn invocations(&self) -> Vec<(String, Vec<String>)> {
        self.state
            .read()
            .expect("mock lock poisoned")
            .invocations
            .clone()
    }

    pub fn was_invoked(&self, program: &str, args: &[&str]) -> bool {
        let target: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        self.state
            .read()
            .expect("mock lock poisoned")
            .invocations
            .iter()
            .any(|(p, a)| p == program && a == &target)
    }
}

impl CommandRunner for MockSys {
    fn run(&self, program: &str, args: &[&str]) -> RootResult<CommandOutput> {
        let args_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let static_match = {
            let mut state = self.state.write().expect("mock lock poisoned");
            state
                .invocations
                .push((program.to_string(), args_vec.clone()));
            if let Some(out) = state.commands.get(&(program.to_string(), args_vec)) {
                Some(out.clone())
            } else if args.is_empty() {
                state
                    .commands
                    .get(&(program.to_string(), Vec::new()))
                    .cloned()
            } else {
                None
            }
        };
        if let Some(out) = static_match {
            return Ok(out);
        }

        if let Some(handler) = self
            .handler
            .read()
            .expect("mock handler lock poisoned")
            .as_ref()
            && let Some(out) = handler(self, program, args)
        {
            return Ok(out);
        }

        Ok(CommandOutput::err(
            127,
            format!("mock command not stubbed: {program} {}", args.join(" ")),
        ))
    }
}

impl FsOps for MockSys {
    fn read_bytes(&self, path: &Path) -> RootResult<Vec<u8>> {
        let norm = Self::normalize(path);
        let state = self.state.read().expect("mock lock poisoned");
        state
            .files
            .get(&norm)
            .cloned()
            .ok_or(RootError::NotFound(norm))
    }

    fn read_to_string(&self, path: &Path) -> RootResult<String> {
        let bytes = self.read_bytes(path)?;
        String::from_utf8(bytes)
            .map_err(|e| RootError::Io(std::io::Error::new(ErrorKind::InvalidData, e)))
    }

    fn write_bytes(&self, path: &Path, data: &[u8]) -> RootResult<()> {
        let norm = Self::normalize(path);
        let mut state = self.state.write().expect("mock lock poisoned");
        if let Some(parent) = Path::new(&norm).parent() {
            let p_norm = Self::normalize(parent);
            if !p_norm.is_empty() {
                Self::insert_dir_ancestors(&mut state.dirs, &p_norm);
            }
        }
        state.files.insert(norm.clone(), data.to_vec());
        state.modes.entry(norm).or_insert(0o644);
        Ok(())
    }

    fn write_string(&self, path: &Path, data: &str) -> RootResult<()> {
        self.write_bytes(path, data.as_bytes())
    }

    fn exists(&self, path: &Path) -> bool {
        let norm = Self::normalize(path);
        let state = self.state.read().expect("mock lock poisoned");
        state.files.contains_key(&norm) || state.dirs.contains(&norm)
    }

    fn is_file(&self, path: &Path) -> bool {
        let norm = Self::normalize(path);
        self.state
            .read()
            .expect("mock lock poisoned")
            .files
            .contains_key(&norm)
    }

    fn is_dir(&self, path: &Path) -> bool {
        let norm = Self::normalize(path);
        self.state
            .read()
            .expect("mock lock poisoned")
            .dirs
            .contains(&norm)
    }

    fn create_dir_all(&self, path: &Path) -> RootResult<()> {
        let norm = Self::normalize(path);
        self.ensure_dir_locked(&norm);
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> RootResult<()> {
        let norm = Self::normalize(path);
        let mut state = self.state.write().expect("mock lock poisoned");
        state.files.remove(&norm);
        state.modes.remove(&norm);
        Ok(())
    }

    fn remove_dir_all(&self, path: &Path) -> RootResult<()> {
        let norm = Self::normalize(path);
        let prefix = if norm == "/" {
            "/".to_string()
        } else {
            format!("{norm}/")
        };
        let mut state = self.state.write().expect("mock lock poisoned");
        state
            .files
            .retain(|k, _| k != &norm && !k.starts_with(&prefix));
        state
            .modes
            .retain(|k, _| k != &norm && !k.starts_with(&prefix));
        state.dirs.retain(|k| k != &norm && !k.starts_with(&prefix));
        Ok(())
    }

    fn read_dir_names(&self, path: &Path) -> RootResult<Vec<String>> {
        let norm = Self::normalize(path);
        let state = self.state.read().expect("mock lock poisoned");
        if !state.dirs.contains(&norm) {
            return Err(RootError::NotFound(norm));
        }
        let prefix = if norm == "/" {
            "/".to_string()
        } else {
            format!("{norm}/")
        };
        let mut children = BTreeSet::new();
        for f in state.files.keys() {
            if let Some(rest) = f.strip_prefix(&prefix)
                && let Some(first) = rest.split('/').next()
                && !first.is_empty()
            {
                children.insert(first.to_string());
            }
        }
        for d in &state.dirs {
            if let Some(rest) = d.strip_prefix(&prefix)
                && let Some(first) = rest.split('/').next()
                && !first.is_empty()
            {
                children.insert(first.to_string());
            }
        }
        Ok(children.into_iter().collect())
    }

    fn set_permissions_mode(&self, path: &Path, mode: u32) -> RootResult<()> {
        let norm = Self::normalize(path);
        let mut state = self.state.write().expect("mock lock poisoned");
        if !state.files.contains_key(&norm) && !state.dirs.contains(&norm) {
            return Err(RootError::NotFound(norm));
        }
        state.modes.insert(norm, mode & 0o7777);
        Ok(())
    }

    fn get_permissions_mode(&self, path: &Path) -> RootResult<u32> {
        let norm = Self::normalize(path);
        let state = self.state.read().expect("mock lock poisoned");
        state
            .modes
            .get(&norm)
            .copied()
            .ok_or(RootError::NotFound(norm))
    }

    fn rename_path(&self, from: &Path, to: &Path) -> RootResult<()> {
        let from_norm = Self::normalize(from);
        let to_norm = Self::normalize(to);
        if from_norm == to_norm {
            return Ok(());
        }

        let mut state = self.state.write().expect("mock lock poisoned");
        let is_file = state.files.contains_key(&from_norm);
        let is_dir = state.dirs.contains(&from_norm);
        if !is_file && !is_dir {
            return Err(RootError::NotFound(from_norm));
        }

        if let Some(parent) = Path::new(&to_norm).parent() {
            let p_norm = Self::normalize(parent);
            if !p_norm.is_empty() {
                Self::insert_dir_ancestors(&mut state.dirs, &p_norm);
            }
        }

        let from_prefix = if from_norm == "/" {
            "/".to_string()
        } else {
            format!("{from_norm}/")
        };

        let remap = |key: &str| -> Option<String> {
            if key == from_norm {
                Some(to_norm.clone())
            } else if let Some(rest) = key.strip_prefix(&from_prefix) {
                if to_norm == "/" {
                    Some(format!("/{rest}"))
                } else {
                    Some(format!("{to_norm}/{rest}"))
                }
            } else {
                None
            }
        };

        let to_prefix = if to_norm == "/" {
            "/".to_string()
        } else {
            format!("{to_norm}/")
        };

        // Remove any overwritten entries at destination if replacing a file/dir
        state
            .files
            .retain(|k, _| k != &to_norm && !k.starts_with(&to_prefix));
        state
            .modes
            .retain(|k, _| k != &to_norm && !k.starts_with(&to_prefix));
        state
            .dirs
            .retain(|k| k != &to_norm && !k.starts_with(&to_prefix));

        let mut moved_files = Vec::new();
        let mut kept_files = BTreeMap::new();
        for (k, v) in std::mem::take(&mut state.files) {
            if let Some(new_k) = remap(&k) {
                moved_files.push((new_k, v));
            } else {
                kept_files.insert(k, v);
            }
        }
        state.files = kept_files;
        for (k, v) in moved_files {
            state.files.insert(k, v);
        }

        let mut moved_modes = Vec::new();
        let mut kept_modes = BTreeMap::new();
        for (k, v) in std::mem::take(&mut state.modes) {
            if let Some(new_k) = remap(&k) {
                moved_modes.push((new_k, v));
            } else {
                kept_modes.insert(k, v);
            }
        }
        state.modes = kept_modes;
        for (k, v) in moved_modes {
            state.modes.insert(k, v);
        }

        let mut moved_dirs = Vec::new();
        let mut kept_dirs = BTreeSet::new();
        for d in std::mem::take(&mut state.dirs) {
            if let Some(new_d) = remap(&d) {
                moved_dirs.push(new_d);
            } else {
                kept_dirs.insert(d);
            }
        }
        state.dirs = kept_dirs;
        for d in moved_dirs {
            state.dirs.insert(d);
        }

        Ok(())
    }

    fn sync_file(&self, path: &Path) -> RootResult<()> {
        let norm = Self::normalize(path);
        let state = self.state.read().expect("mock lock poisoned");
        if !state.files.contains_key(&norm) {
            return Err(RootError::NotFound(norm));
        }
        Ok(())
    }

    fn append_line_synced(&self, path: &Path, line: &str) -> RootResult<()> {
        let norm = Self::normalize(path);
        let mut state = self.state.write().expect("mock lock poisoned");
        if let Some(parent) = Path::new(&norm).parent() {
            let p_norm = Self::normalize(parent);
            if !p_norm.is_empty() {
                Self::insert_dir_ancestors(&mut state.dirs, &p_norm);
            }
        }
        let buf = state.files.entry(norm.clone()).or_default();
        buf.extend_from_slice(line.as_bytes());
        if !line.ends_with('\n') {
            buf.push(b'\n');
        }
        state.modes.entry(norm).or_insert(0o600);
        Ok(())
    }

    fn read_at(&self, path: &Path, offset: u64, len: usize) -> RootResult<Vec<u8>> {
        let norm = Self::normalize(path);
        let state = self.state.read().expect("mock lock poisoned");
        let buf = state.files.get(&norm).ok_or(RootError::NotFound(norm))?;
        let start = usize::try_from(offset)
            .map_err(|_| RootError::Io(std::io::Error::new(ErrorKind::InvalidInput, "offset")))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| RootError::Io(std::io::Error::new(ErrorKind::InvalidInput, "length")))?;
        if end > buf.len() {
            return Err(RootError::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "read_at past EOF",
            )));
        }
        Ok(buf[start..end].to_vec())
    }

    fn write_at(&self, path: &Path, offset: u64, data: &[u8]) -> RootResult<()> {
        let norm = Self::normalize(path);
        let mut state = self.state.write().expect("mock lock poisoned");
        let buf = state
            .files
            .get_mut(&norm)
            .ok_or(RootError::NotFound(norm))?;
        let start = usize::try_from(offset)
            .map_err(|_| RootError::Io(std::io::Error::new(ErrorKind::InvalidInput, "offset")))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| RootError::Io(std::io::Error::new(ErrorKind::InvalidInput, "length")))?;
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[start..end].copy_from_slice(data);
        Ok(())
    }
}

/// Writes `data` atomically to `path` via a sibling temporary file (`write -> chmod -> fsync -> rename`).
/// Cleans up the temporary file if any step fails.
pub fn write_file_atomic(sys: &dyn FsOps, path: &Path, data: &[u8], mode: u32) -> RootResult<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        sys.create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{file_name}.aura.tmp"));
    let res = (|| -> RootResult<()> {
        sys.write_bytes(&tmp, data)?;
        sys.set_permissions_mode(&tmp, mode)?;
        sys.sync_file(&tmp)?;
        sys.rename_path(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = sys.remove_file(&tmp);
    }
    res
}

/// Recursively copies a directory tree using `FsOps`.
pub fn copy_dir_recursive(sys: &dyn FsOps, src: &Path, dst: &Path) -> RootResult<()> {
    sys.create_dir_all(dst)?;
    for name in sys.read_dir_names(src)? {
        let src_child = PathBuf::from(src).join(&name);
        let dst_child = PathBuf::from(dst).join(&name);
        if sys.is_dir(&src_child) {
            copy_dir_recursive(sys, &src_child, &dst_child)?;
        } else if sys.is_file(&src_child) {
            let data = sys.read_bytes(&src_child)?;
            sys.write_bytes(&dst_child, &data)?;
            if let Ok(mode) = sys.get_permissions_mode(&src_child) {
                let _ = sys.set_permissions_mode(&dst_child, mode);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_file_atomic_sets_mode_and_leaves_no_temp_file() {
        let sys = MockSys::new();
        let target = Path::new("/data/adb/aura/secret.cfg");
        write_file_atomic(&sys, target, b"atomic-payload", 0o600).unwrap();
        assert_eq!(sys.read_bytes(target).unwrap(), b"atomic-payload");
        assert_eq!(sys.get_permissions_mode(target).unwrap(), 0o600);
        assert!(!sys.exists(Path::new("/data/adb/aura/.secret.cfg.aura.tmp")));

        // Overwrite preserves new content and mode without leaving temp files.
        write_file_atomic(&sys, target, b"updated-payload", 0o644).unwrap();
        assert_eq!(sys.read_bytes(target).unwrap(), b"updated-payload");
        assert_eq!(sys.get_permissions_mode(target).unwrap(), 0o644);
        assert!(!sys.exists(Path::new("/data/adb/aura/.secret.cfg.aura.tmp")));
    }
}
