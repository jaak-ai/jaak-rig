//! Fixed, single-request OpenAI-compatible transport for injected test clients only.
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use rig_core::providers::openai::{wire::Auth, OpenAIConfig};
use rig_http::{
    http_client::{
        middleware::{Exchange, HttpMiddleware},
        DynHttpClient, Error as HttpError, Result as HttpResult,
    },
    wasm_compat::WasmBoxedFuture,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

pub(super) const ALIAS: &str = "fixture-model";
const BASE: &str = "https://proxy.invalid/v1";
const MAX_BODY: usize = 128 * 1024;

/// Builds a model with a per-instance one-request guard and durable metadata audit.
pub(super) fn model(
    client: DynHttpClient,
    sink: Arc<dyn jaak_rig_core::audit::AuditSink>,
    key: String,
) -> rig_core::driver::Model<rig_core::providers::openai::wire::Chat> {
    let http = client.with_middleware(ProxyGuard {
        sink,
        key,
        used: AtomicBool::new(false),
    });
    OpenAIConfig::new("")
        .with_auth(Auth::OptionalBearer)
        .with_base_url(BASE)
        .connect(http)
        .chat(ALIAS)
}

struct ProxyGuard {
    sink: Arc<dyn jaak_rig_core::audit::AuditSink>,
    key: String,
    used: AtomicBool,
}

fn blocked() -> HttpError {
    HttpError::Permanent("proxy request rejected by local guard".into())
}

fn header_names(headers: &HeaderMap) -> Vec<String> {
    headers
        .keys()
        .map(|name| name.as_str().to_owned())
        .collect()
}

fn valid_body(body: &[u8]) -> bool {
    if body.len() > MAX_BODY {
        return false;
    }
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    payload["model"] == ALIAS
        && payload["stream"] != true
        && !payload["tools"]
            .as_array()
            .is_some_and(|tools| !tools.is_empty())
}

impl HttpMiddleware for ProxyGuard {
    fn before_request_headers<'a>(
        &'a self,
        exchange: Exchange<'a>,
        headers: &'a mut HeaderMap,
    ) -> WasmBoxedFuture<'a, HttpResult<()>> {
        Box::pin(async move {
            if exchange.method != Method::POST
                || exchange.uri.to_string() != format!("{BASE}/chat/completions")
                || headers.contains_key("authorization")
                || headers.contains_key("cookie")
                || self.used.swap(true, Ordering::SeqCst)
            {
                return Err(blocked());
            }
            self.sink
                .record(
                    "proxy_request_headers",
                    &json!({
                        "key": self.key,
                        "method": exchange.method.as_str(),
                        "uri": exchange.uri.to_string(),
                        "header_names": header_names(headers),
                    }),
                )
                .map_err(|_| blocked())?;
            Ok(())
        })
    }

    fn before_request_body<'a>(
        &'a self,
        exchange: Exchange<'a>,
        _: &'a HeaderMap,
        body: Bytes,
    ) -> WasmBoxedFuture<'a, HttpResult<Bytes>> {
        Box::pin(async move {
            if !valid_body(&body) {
                return Err(blocked());
            }
            self.sink
                .record(
                    "proxy_request_body",
                    &json!({
                        "key": self.key,
                        "method": exchange.method.as_str(),
                        "uri": exchange.uri.to_string(),
                        "bytes": body.len(),
                        "sha256": format!("{:x}", Sha256::digest(&body)),
                    }),
                )
                .map_err(|_| blocked())?;
            Ok(body)
        })
    }

    fn after_response<'a>(
        &'a self,
        exchange: Exchange<'a>,
        status: StatusCode,
        _headers: &'a HeaderMap,
    ) -> WasmBoxedFuture<'a, HttpResult<()>> {
        Box::pin(async move {
            self.sink
                .record(
                    "proxy_response",
                    &json!({
                        "key": self.key,
                        "method": exchange.method.as_str(),
                        "uri": exchange.uri.to_string(),
                        "status": status.as_u16(),
                    }),
                )
                .map_err(|_| blocked())?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn middleware_allows_one_chat_request_and_refuses_reuse() {
        use rig_http::{http_client::HttpClientExt, test_utils::RecordingHttpClient};
        let recording = RecordingHttpClient::new("{}");
        let guard = ProxyGuard {
            sink: Arc::new(jaak_rig_core::audit::MemoryJournal::new(Arc::new(
                jaak_rig_core::audit::ManualClock::new(7),
            ))),
            key: "case-1".into(),
            used: AtomicBool::new(false),
        };
        let client = DynHttpClient::new(recording.clone()).with_middleware(guard);
        let post = || {
            http::Request::post(format!("{BASE}/chat/completions"))
                .body(Bytes::from_static(
                    br#"{"model":"fixture-model","messages":[{"role":"user","content":"demo"}]}"#,
                ))
                .unwrap()
        };
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                assert!(client.send(post()).await.is_ok());
                assert!(client.send(post()).await.is_err());
            });
        assert_eq!(recording.requests().len(), 1);
        assert!(!valid_body(&[b' '; MAX_BODY + 1]));
        assert!(!valid_body(br#"{"model":"fixture-model","tools":[{}]}"#));
    }
}
