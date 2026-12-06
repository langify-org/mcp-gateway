//! Streaming Server-Sent Events (SSE) parser, serializer, and abort-on-drop `MuxBody`.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::protocol::MuxBody;

/// Exact MCP `2026-07-28` SSE keepalive comment.
pub const SSE_KEEPALIVE: &[u8] = b": keepalive\n\n";

/// Error encountered while reading an HTTP body or parsing an SSE stream.
#[derive(Debug, thiserror::Error)]
pub enum BodyReadError {
    #[error("body exceeded maximum size of {0} bytes")]
    TooLarge(usize),
    #[error("body stream I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SSE stream contained invalid UTF-8")]
    InvalidUtf8,
}

/// A parsed Server-Sent Event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
}

impl SseEvent {
    /// Returns `true` for MCP Streamable HTTP priming events carrying an empty `data:`
    /// payload (e.g. `id: 1\ndata:\n\n`) (`MAJ-01`).
    #[must_use]
    pub fn is_priming(&self) -> bool {
        self.data.is_empty()
    }
}

/// Unified classification of an SSE event carrying an MCP JSON-RPC 2.0 frame (`MAJ-01`).
#[derive(Debug)]
pub(crate) enum SseJsonRpcEvent {
    /// Empty `data:` priming event (e.g. `id: 1\ndata:\n\n`) — skip cleanly.
    Priming,
    /// Valid JSON-RPC 2.0 notification (`method` present, no `id`).
    Notification { method: String, message: Value },
    /// Valid JSON-RPC 2.0 response (`id` present, no `method`, with `result` or `error` object).
    Response {
        message: Value,
        is_result: bool,
        is_error: bool,
    },
    /// Server-initiated JSON-RPC request (`method` and `id` both present).
    ServerRequest { method: String },
    /// Non-empty `data:` payload containing invalid JSON or a malformed JSON-RPC envelope.
    Malformed(&'static str),
}

/// Classifies a parsed [`SseEvent`] consistently across `dispatch_one`, `subscriptions/listen`,
/// and `2025-xx` SSE response decoding (`MAJ-01`).
pub(crate) fn classify_sse_jsonrpc(ev: &SseEvent) -> SseJsonRpcEvent {
    if ev.is_priming() {
        return SseJsonRpcEvent::Priming;
    }

    let Ok(msg) = serde_json::from_str::<Value>(&ev.data) else {
        return SseJsonRpcEvent::Malformed("upstream SSE frame contained invalid JSON");
    };
    if !msg.is_object() {
        return SseJsonRpcEvent::Malformed("upstream SSE JSON-RPC frame must be an object");
    }

    let method = msg.get("method").and_then(Value::as_str).map(str::to_owned);
    let has_id = msg.get("id").is_some();

    match (method, has_id) {
        (Some(method), true) => SseJsonRpcEvent::ServerRequest { method },
        (Some(method), false) => SseJsonRpcEvent::Notification {
            method,
            message: msg,
        },
        (None, true) => {
            let is_result = msg.get("result").is_some();
            let is_error = msg.get("error").is_some_and(Value::is_object);
            if !is_result && !is_error {
                SseJsonRpcEvent::Malformed(
                    "upstream SSE response frame contained neither result nor error",
                )
            } else {
                SseJsonRpcEvent::Response {
                    message: msg,
                    is_result,
                    is_error,
                }
            }
        }
        (None, false) => {
            SseJsonRpcEvent::Malformed("upstream SSE frame missing both method and id")
        }
    }
}

/// Incremental WHATWG SSE parser supporting arbitrary chunk boundaries,
/// `\r\n` / `\n` / `\r` line endings, comments, and multi-line `data:` fields.
pub struct SseParser {
    buf: Vec<u8>,
    event: Option<String>,
    data_lines: Vec<String>,
    id: Option<String>,
    max_event_bytes: usize,
    buffered_data_bytes: usize,
    pending_cr: bool,
}

impl SseParser {
    #[must_use]
    pub fn new(max_event_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            event: None,
            data_lines: Vec::new(),
            id: None,
            max_event_bytes,
            buffered_data_bytes: 0,
            pending_cr: false,
        }
    }

    /// Feeds raw bytes from an HTTP body chunk and returns any completed SSE events.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, BodyReadError> {
        let mut events = Vec::new();
        let mut slice = chunk;

        if self.pending_cr {
            self.pending_cr = false;
            if slice.first() == Some(&b'\n') {
                slice = &slice[1..];
            }
        }

        let mut i = 0;
        while i < slice.len() {
            let b = slice[i];
            if b == b'\n' || b == b'\r' {
                if b == b'\r' {
                    if i + 1 < slice.len() {
                        if slice[i + 1] == b'\n' {
                            i += 1;
                        }
                    } else {
                        self.pending_cr = true;
                    }
                }
                let line = std::str::from_utf8(&self.buf)
                    .map_err(|_| BodyReadError::InvalidUtf8)?
                    .to_owned();
                self.buf.clear();
                self.process_line(&line, &mut events)?;
            } else {
                if self.buf.len() >= self.max_event_bytes {
                    return Err(BodyReadError::TooLarge(self.max_event_bytes));
                }
                self.buf.push(b);
            }
            i += 1;
        }

        Ok(events)
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<SseEvent>) -> Result<(), BodyReadError> {
        if line.is_empty() {
            if !self.data_lines.is_empty() {
                let data = self.data_lines.join("\n");
                out.push(SseEvent {
                    event: self.event.take(),
                    data,
                    id: self.id.take(),
                });
                self.data_lines.clear();
                self.buffered_data_bytes = 0;
            } else {
                self.event = None;
            }
            return Ok(());
        }

        // Comment line (e.g. ": keepalive") — ignore.
        if line.starts_with(':') {
            return Ok(());
        }

        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "data" => {
                self.buffered_data_bytes =
                    self.buffered_data_bytes.saturating_add(raw_val.len() + 1);
                if self.buffered_data_bytes > self.max_event_bytes {
                    return Err(BodyReadError::TooLarge(self.max_event_bytes));
                }
                self.data_lines.push(raw_val.to_owned());
            }
            "event" => {
                self.event = Some(raw_val.to_owned());
            }
            "id" if !raw_val.contains('\0') => {
                self.id = Some(raw_val.to_owned());
            }
            _ => {}
        }

        Ok(())
    }
}

/// Formats a JSON-RPC message as a single SSE `data:` frame.
#[must_use]
pub fn format_sse_json(value: &Value) -> Bytes {
    let json_str = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    let mut out = String::with_capacity(6 + json_str.len() + 2);
    out.push_str("data: ");
    out.push_str(&json_str);
    out.push_str("\n\n");
    Bytes::from(out)
}

/// Aborts a spawned Tokio task immediately when dropped.
pub(crate) struct AbortOnDrop(pub(crate) AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Synchronous cleanup hook invoked on [`ChannelBody`] drop (e.g. releasing shared permits
/// or in-flight cancellation entries immediately without waiting for aborted tasks to poll).
pub(crate) struct DropCallback(Option<Box<dyn FnOnce() + Send>>);

impl DropCallback {
    pub(crate) fn new(f: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(f)))
    }
}

impl Drop for DropCallback {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// Streaming [`http_body::Body`] backed by a Tokio `mpsc` channel that aborts all
/// attached tasks and runs synchronous cleanup hooks immediately on drop.
struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
    _guards: Vec<AbortOnDrop>,
    _on_drop: Option<DropCallback>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

/// Wraps an `mpsc::Receiver`, task abort-guards, and an optional synchronous drop hook
/// into a [`MuxBody`].
pub(crate) fn channel_body(
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
    guards: Vec<AbortOnDrop>,
    on_drop: Option<DropCallback>,
) -> MuxBody {
    ChannelBody {
        rx,
        _guards: guards,
        _on_drop: on_drop,
    }
    .boxed_unsync()
}

/// Collects a [`MuxBody`] up to `max_bytes`.
///
/// Fast path: when the body yields a single non-empty [`Bytes`] frame before EOF
/// (the common case for already-buffered requests), returns it directly without
/// allocating or copying into a [`BytesMut`].
pub(crate) async fn read_body_bounded(
    mut body: MuxBody,
    max_bytes: usize,
) -> Result<Bytes, BodyReadError> {
    let mut first: Option<Bytes> = None;
    let mut buf: Option<BytesMut> = None;

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                continue;
            }
            if let Some(ref mut out) = buf {
                let Some(total) = out.len().checked_add(data.len()) else {
                    return Err(BodyReadError::TooLarge(max_bytes));
                };
                if total > max_bytes {
                    return Err(BodyReadError::TooLarge(max_bytes));
                }
                out.extend_from_slice(&data);
            } else if let Some(prev) = first.take() {
                let Some(total) = prev.len().checked_add(data.len()) else {
                    return Err(BodyReadError::TooLarge(max_bytes));
                };
                if total > max_bytes {
                    return Err(BodyReadError::TooLarge(max_bytes));
                }
                let mut out = BytesMut::with_capacity(total);
                out.extend_from_slice(&prev);
                out.extend_from_slice(&data);
                buf = Some(out);
            } else {
                if data.len() > max_bytes {
                    return Err(BodyReadError::TooLarge(max_bytes));
                }
                first = Some(data);
            }
        }
    }

    if let Some(out) = buf {
        Ok(out.freeze())
    } else {
        Ok(first.unwrap_or_default())
    }
}

/// Reads an SSE response body and returns the first JSON-RPC response message
/// (having `"id"`, no `"method"`, and either `"result"` or `"error"`). Used for
/// `2025-xx` upstreams that return `text/event-stream` for `initialize` or list RPCs.
pub(crate) async fn read_first_jsonrpc_from_sse(
    mut body: MuxBody,
    max_bytes: usize,
) -> Result<Option<Value>, BodyReadError> {
    let mut parser = SseParser::new(max_bytes);
    let mut total_bytes: usize = 0;

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Ok(data) = frame.into_data() {
            total_bytes = total_bytes.saturating_add(data.len());
            if total_bytes > max_bytes {
                return Err(BodyReadError::TooLarge(max_bytes));
            }
            for ev in parser.push(&data)? {
                match classify_sse_jsonrpc(&ev) {
                    SseJsonRpcEvent::Response { message, .. } => return Ok(Some(message)),
                    SseJsonRpcEvent::Priming
                    | SseJsonRpcEvent::Notification { .. }
                    | SseJsonRpcEvent::ServerRequest { .. }
                    | SseJsonRpcEvent::Malformed(_) => {}
                }
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_handles_chunk_splits_crlf_comments_and_multiline_data() {
        let mut parser = SseParser::new(1024);
        assert!(parser.push(b": keepalive\r\n\r\n").unwrap().is_empty());

        let mut all = Vec::new();
        all.extend(parser.push(b"event: message\r").unwrap());
        all.extend(parser.push(b"\ndata: {\"a\":1}\r\n").unwrap());
        all.extend(parser.push(b"\r\n").unwrap());
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].event.as_deref(), Some("message"));
        assert_eq!(all[0].data, "{\"a\":1}");

        let evs = parser.push(b"data: line1\ndata:line2\n\n").unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].data, "line1\nline2");
    }

    #[test]
    fn sse_parser_enforces_size_limit() {
        let mut parser = SseParser::new(16);
        let err = parser.push(b"data: 0123456789abcdef0123456789\n\n");
        assert!(matches!(err, Err(BodyReadError::TooLarge(16))));
    }

    struct FramesBody(std::collections::VecDeque<Result<Frame<Bytes>, std::io::Error>>);

    impl Body for FramesBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.pop_front())
        }
    }

    fn frames_body(chunks: impl IntoIterator<Item = Bytes>) -> MuxBody {
        let frames = chunks.into_iter().map(|b| Ok(Frame::data(b))).collect();
        FramesBody(frames).boxed_unsync()
    }

    #[tokio::test]
    async fn read_body_bounded_single_frame_fast_path_multi_frame_and_limits() {
        let empty = read_body_bounded(crate::protocol::empty_body(), 0)
            .await
            .unwrap();
        assert!(empty.is_empty());

        let payload = Bytes::from(b"single-frame-payload".to_vec());
        let expected_ptr = payload.as_ptr();
        let got = read_body_bounded(crate::protocol::full_body(payload.clone()), payload.len())
            .await
            .unwrap();
        assert_eq!(got, payload);
        assert_eq!(got.as_ptr(), expected_ptr);

        let surrounded = read_body_bounded(
            frames_body([Bytes::new(), payload.clone(), Bytes::new()]),
            payload.len(),
        )
        .await
        .unwrap();
        assert_eq!(surrounded, payload);
        assert_eq!(surrounded.as_ptr(), expected_ptr);

        let err = read_body_bounded(
            crate::protocol::full_body(payload.clone()),
            payload.len() - 1,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, BodyReadError::TooLarge(n) if n == payload.len() - 1));

        let multi = read_body_bounded(
            frames_body([
                Bytes::from_static(b"hel"),
                Bytes::from_static(b"lo "),
                Bytes::from_static(b"world"),
            ]),
            11,
        )
        .await
        .unwrap();
        assert_eq!(multi, Bytes::from_static(b"hello world"));

        let err2 = read_body_bounded(
            frames_body([Bytes::from_static(b"hello"), Bytes::from_static(b"!")]),
            5,
        )
        .await
        .unwrap_err();
        assert!(matches!(err2, BodyReadError::TooLarge(5)));
    }

    #[tokio::test]
    async fn classify_sse_jsonrpc_skips_priming_and_flags_malformed_json() {
        let mut parser = SseParser::new(1024);
        let priming = parser.push(b"id: 1\ndata:\n\n").unwrap();
        assert_eq!(priming.len(), 1);
        assert!(priming[0].is_priming());
        assert!(matches!(
            classify_sse_jsonrpc(&priming[0]),
            SseJsonRpcEvent::Priming
        ));

        let bad = parser.push(b"data: {broken\n\n").unwrap();
        assert_eq!(bad.len(), 1);
        assert!(!bad[0].is_priming());
        assert!(matches!(
            classify_sse_jsonrpc(&bad[0]),
            SseJsonRpcEvent::Malformed(_)
        ));

        let sse_body = frames_body([
            Bytes::from_static(b"id: 1\ndata:\n\n"),
            Bytes::from_static(b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n"),
            Bytes::from_static(b"data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n"),
        ]);
        let msg = read_first_jsonrpc_from_sse(sse_body, 4096)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg["id"], 7);
        assert_eq!(msg["result"]["ok"], true);
    }
}
