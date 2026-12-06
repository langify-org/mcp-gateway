//! Neutral classified upstream transport error ([`TransportError`]) shared across
//! `token-vault`, `mcp-mux`, and `mcp-gateway`.

use std::fmt;

use crate::ident::UpstreamId;

/// Classification of an upstream transport timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeoutKind {
    /// TCP or TLS connection establishment timed out.
    Connect,
    /// Waiting for upstream HTTP response headers timed out.
    Header,
    /// Total deadline for a non-streaming JSON-RPC response elapsed.
    Total,
    /// Idle gap between chunks of a streaming response elapsed.
    Idle,
}

impl fmt::Display for TimeoutKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Connect => "connect",
            Self::Header => "header",
            Self::Total => "total",
            Self::Idle => "idle",
        };
        f.write_str(label)
    }
}

/// Neutral classified upstream transport failure.
///
/// Intentionally carries no `token-vault` internal lifecycle vocabulary and never maps
/// to downstream HTTP `401 Unauthorized`. Every variant retains the target [`UpstreamId`]
/// and is matched exhaustively across Layer 1/Layer 2 consumers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// Upstream credential is missing, revoked, or requires operator re-authorization.
    #[error("upstream {upstream} requires authorization")]
    AuthRequired { upstream: UpstreamId },

    /// Transient upstream failure where retrying after `retry_after_secs` may succeed.
    #[error("upstream {upstream} temporarily unavailable")]
    Retryable {
        upstream: UpstreamId,
        retry_after_secs: Option<u64>,
    },

    /// Upstream concurrency permit pool is saturated.
    #[error("upstream {upstream} overloaded")]
    Overloaded { upstream: UpstreamId },

    /// Upstream request exceeded a transport timeout.
    #[error("upstream {upstream} timed out ({kind})")]
    Timeout {
        upstream: UpstreamId,
        kind: TimeoutKind,
    },

    /// Upstream could not be reached (unknown upstream, DNS/TCP/TLS/I/O failure).
    #[error("upstream {upstream} unreachable: {detail}")]
    Unreachable {
        upstream: UpstreamId,
        detail: String,
    },

    /// Upstream violated HTTP/OAuth/MCP transport expectations (e.g. rejected 401 replay,
    /// unexpected redirect, or malformed response).
    #[error("upstream {upstream} protocol error: {detail}")]
    Protocol {
        upstream: UpstreamId,
        detail: String,
    },
}

impl TransportError {
    /// Returns the [`UpstreamId`] associated with this transport error.
    #[must_use]
    pub fn upstream(&self) -> &UpstreamId {
        match self {
            Self::AuthRequired { upstream }
            | Self::Retryable { upstream, .. }
            | Self::Overloaded { upstream }
            | Self::Timeout { upstream, .. }
            | Self::Unreachable { upstream, .. }
            | Self::Protocol { upstream, .. } => upstream,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_variants_expose_upstream_and_display_cleanly() {
        let u = UpstreamId::parse("calendar").unwrap();
        let cases = [
            TransportError::AuthRequired {
                upstream: u.clone(),
            },
            TransportError::Retryable {
                upstream: u.clone(),
                retry_after_secs: Some(5),
            },
            TransportError::Overloaded {
                upstream: u.clone(),
            },
            TransportError::Timeout {
                upstream: u.clone(),
                kind: TimeoutKind::Connect,
            },
            TransportError::Timeout {
                upstream: u.clone(),
                kind: TimeoutKind::Header,
            },
            TransportError::Timeout {
                upstream: u.clone(),
                kind: TimeoutKind::Total,
            },
            TransportError::Timeout {
                upstream: u.clone(),
                kind: TimeoutKind::Idle,
            },
            TransportError::Unreachable {
                upstream: u.clone(),
                detail: "connection refused".to_owned(),
            },
            TransportError::Protocol {
                upstream: u.clone(),
                detail: "unexpected redirect".to_owned(),
            },
        ];

        for err in &cases {
            assert_eq!(err.upstream(), &u);
            assert!(err.to_string().contains("calendar"));
        }
    }
}
