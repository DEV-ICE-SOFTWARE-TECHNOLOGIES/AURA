//! Typed `/api/v1/rpc` dispatcher bridging authenticated HTTP requests to `aurad` IPC.

use aura_su::{IpcRequest, IpcResponse};

/// Backend dispatcher for typed `aurad` IPC requests.
///
/// Implemented by the live `aurad` Unix-socket bridge in `aura-cli` and by
/// deterministic in-memory mocks in CI tests.
pub trait RpcDispatcher: Send + Sync {
    fn dispatch(&self, req: IpcRequest) -> IpcResponse;
}

/// Decodes a UTF-8 JSON `IpcRequest`, dispatches it through `dispatcher`,
/// and returns `(http_status_code, json_body)`.
pub fn handle_rpc_json(dispatcher: &dyn RpcDispatcher, body: &[u8]) -> (u16, String) {
    if body.is_empty() {
        let resp = IpcResponse::err("BAD_REQUEST", "empty RPC request body", true);
        return (400, serialize_response(&resp));
    }

    let req: IpcRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            let resp = IpcResponse::err("INVALID_JSON", format!("invalid IpcRequest: {err}"), true);
            return (400, serialize_response(&resp));
        }
    };

    let resp = dispatcher.dispatch(req);
    let status = match &resp {
        IpcResponse::Ok { .. } => 200,
        IpcResponse::Err { code, .. } if code == "EACCES" => 403,
        IpcResponse::Err { .. } => 200,
    };
    (status, serialize_response(&resp))
}

fn serialize_response(resp: &IpcResponse) -> String {
    serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"status":"err","code":"SERIALIZE","message":"failed to encode IPC response","recoverable":true}"#
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoDispatcher;

    impl RpcDispatcher for EchoDispatcher {
        fn dispatch(&self, req: IpcRequest) -> IpcResponse {
            match req {
                IpcRequest::Ping => IpcResponse::ok(serde_json::json!({ "pong": true, "euid": 0 })),
                _ => IpcResponse::err("EACCES", "denied in test", false),
            }
        }
    }

    #[test]
    fn rpc_bridge_handles_valid_and_invalid_payloads() {
        let disp = EchoDispatcher;
        let (code, body) = handle_rpc_json(&disp, br#"{"op":"ping"}"#);
        assert_eq!(code, 200);
        let decoded: IpcResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(
            decoded,
            IpcResponse::ok(serde_json::json!({ "pong": true, "euid": 0 }))
        );

        let (bad_code, bad_body) = handle_rpc_json(&disp, b"not-json");
        assert_eq!(bad_code, 400);
        assert!(bad_body.contains("INVALID_JSON"));

        let (empty_code, _) = handle_rpc_json(&disp, b"");
        assert_eq!(empty_code, 400);
    }
}
