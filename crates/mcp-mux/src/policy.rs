//! Tool visibility and invocation authorization extension port (`ToolPolicy`, §4.5).
//!
//! In v0.1, [`AllowAllPolicy`] is the default implementation. Future versions (v0.3)
//! can plug in per-upstream allowlists and SHA-256 tool definition pinning without
//! modifying the core multiplexer.

use gateway_core::{GrantId, UpstreamId};
use serde_json::Value;

use crate::transport::CallContext;

/// Context supplied to [`ToolPolicy`] hooks on `tools/list` and `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyContext {
    /// Nominal grant identifier of the authenticated caller.
    pub grant_id: GrantId,
}

impl PolicyContext {
    /// Creates a new [`PolicyContext`].
    #[must_use]
    pub const fn new(grant_id: GrantId) -> Self {
        Self { grant_id }
    }
}

impl From<&CallContext> for PolicyContext {
    fn from(ctx: &CallContext) -> Self {
        Self {
            grant_id: ctx.grant_id.clone(),
        }
    }
}

/// Error returned when [`ToolPolicy::authorize_call`] rejects a `tools/call` invocation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The caller is not permitted to invoke the requested tool.
    #[error("tool call denied by policy: {reason}")]
    Denied { reason: String },
}

impl PolicyError {
    /// Constructs a [`PolicyError::Denied`] with a human-readable reason.
    #[must_use]
    pub fn denied(reason: impl Into<String>) -> Self {
        Self::Denied {
            reason: reason.into(),
        }
    }
}

/// Extension port for filtering advertised tools (`tools/list`) and authorizing
/// tool invocations (`tools/call`).
///
/// Both methods operate on **upstream-local** tool definitions and tool names
/// (prior to gateway `{upstream}__` name qualification), so allowlists and future
/// SHA-256 definition pinning match exact upstream payloads.
pub trait ToolPolicy: Send + Sync {
    /// Filters the raw tool list returned by `upstream` before gateway name qualification.
    fn filter_tools(
        &self,
        ctx: &PolicyContext,
        upstream: &UpstreamId,
        tools: Vec<Value>,
    ) -> Vec<Value>;

    /// Authorizes a `tools/call` targeting `tool_name` on `upstream`.
    fn authorize_call(
        &self,
        ctx: &PolicyContext,
        upstream: &UpstreamId,
        tool_name: &str,
    ) -> Result<(), PolicyError>;
}

/// Default v0.1 [`ToolPolicy`] permitting all tools from all configured upstreams.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllPolicy;

impl ToolPolicy for AllowAllPolicy {
    fn filter_tools(
        &self,
        _ctx: &PolicyContext,
        _upstream: &UpstreamId,
        tools: Vec<Value>,
    ) -> Vec<Value> {
        tools
    }

    fn authorize_call(
        &self,
        _ctx: &PolicyContext,
        _upstream: &UpstreamId,
        _tool_name: &str,
    ) -> Result<(), PolicyError> {
        Ok(())
    }
}
