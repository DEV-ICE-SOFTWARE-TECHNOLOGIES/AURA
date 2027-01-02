//! Unix-domain socket client for talking to `aurad`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use aura_su::ipc::{AURAD_ANDROID_SOCKET_PATH, AURAD_SOCKET_PATH, IpcRequest, IpcResponse};

#[derive(Debug, Clone)]
#[cfg_attr(not(unix), allow(dead_code))]
pub struct IpcClient {
    pub socket_path: PathBuf,
    pub timeout: Duration,
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new(AURAD_SOCKET_PATH)
    }
}

impl IpcClient {
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            timeout: Duration::from_secs(5),
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[cfg(unix)]
    pub fn send(&self, req: IpcRequest) -> Result<IpcResponse, String> {
        use std::os::unix::net::UnixStream;

        use aura_su::ipc::{IpcEnvelope, read_frame, write_frame};

        let mut stream = match UnixStream::connect(&self.socket_path) {
            Ok(s) => s,
            Err(primary_err) if self.socket_path == Path::new(AURAD_SOCKET_PATH) => {
                UnixStream::connect(AURAD_ANDROID_SOCKET_PATH).map_err(|fallback_err| {
                    format!(
                        "connect to aurad socket `{}` failed ({primary_err}); Android init socket `{AURAD_ANDROID_SOCKET_PATH}` also failed ({fallback_err})",
                        self.socket_path.display()
                    )
                })?
            }
            Err(e) => {
                return Err(format!(
                    "connect to aurad socket `{}` failed: {e}",
                    self.socket_path.display()
                ));
            }
        };
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let env = IpcEnvelope::new(1, req);
        write_frame(&mut stream, &env).map_err(|e| format!("write IPC frame failed: {e}"))?;
        let resp: IpcEnvelope<IpcResponse> =
            read_frame(&mut stream).map_err(|e| format!("read IPC response failed: {e}"))?;
        Ok(resp.payload)
    }

    #[cfg(not(unix))]
    pub fn send(&self, _req: IpcRequest) -> Result<IpcResponse, String> {
        Err("aurad Unix-domain socket IPC requires Linux/Android".into())
    }

    pub fn ping(&self) -> Result<IpcResponse, String> {
        self.send(IpcRequest::Ping)
    }

    pub fn open_gui(&self) -> Result<IpcResponse, String> {
        self.send(IpcRequest::OpenGui)
    }

    pub fn get_status(&self) -> Result<IpcResponse, String> {
        self.send(IpcRequest::GetStatus)
    }

    pub fn get_session_status(&self) -> Result<IpcResponse, String> {
        self.send(IpcRequest::GetSessionStatus)
    }

    pub fn trigger_soft_reboot(
        &self,
        reason: impl Into<String>,
        require_preserve_root: bool,
    ) -> Result<IpcResponse, String> {
        self.send(IpcRequest::TriggerSoftReboot {
            reason: reason.into(),
            require_preserve_root,
        })
    }

    #[allow(dead_code)]
    pub fn run_self_test(&self) -> Result<IpcResponse, String> {
        self.send(IpcRequest::RunSelfTest)
    }

    #[allow(dead_code)]
    pub fn run_takeover(
        &self,
        dry_run: bool,
        replace_legacy_managers: bool,
    ) -> Result<IpcResponse, String> {
        self.send(IpcRequest::RunTakeover {
            dry_run,
            replace_legacy_managers,
        })
    }
}
