#![forbid(unsafe_code)]
#![deny(clippy::disallowed_methods, clippy::disallowed_types)]
//! Layer 0 pure value kernel shared by two or more crates in `mcp-gateway`.
//!
//! # Architectural Boundaries
//! - Zero workspace dependencies, zero async runtime, zero cryptography, zero HTTP runtime.
//! - Zero filesystem I/O, `std::env`, network sockets, threads, process calls, or
//!   wall-clock/monotonic time (mechanically enforced by `crates/gateway-core/clippy.toml`).
//! - Only pure value types shared by at least two crates belong here; single-pillar types
//!   remain in their owning Layer 1 crate (`gateway-auth`, `mcp-mux`, or `token-vault`).

pub mod guarded;
pub mod hex;
pub mod ident;
pub mod path;
pub mod refined;
pub mod secret_path;
pub mod time;
pub mod transport;
pub mod url;

pub use crate::guarded::Guarded;
pub use crate::hex::{hex_encode_lower, hex_nibble};
pub use crate::ident::{
    ClientId, ClientIdPred, EndpointName, EndpointNamePred, GrantId, GrantIdPred, IdentError,
    MAX_CLIENT_ID_LEN, MAX_ENDPOINT_NAME_LEN, MAX_UPSTREAM_ID_LEN, UpstreamId, UpstreamIdPred,
};
pub use crate::path::{CleanPath, PathError};
pub use crate::refined::{Predicate, Refined};
pub use crate::secret_path::{Parsed, SecretPath, SecretPathError};
pub use crate::time::{
    MAX_EXPIRY_SECS, UnixSecs, UnixSecsError, clamp_expiry_secs, clamp_token_lifetime_secs,
};
pub use crate::transport::{TimeoutKind, TransportError};
pub use crate::url::{
    HttpHostKind, HttpUrlPolicy, ParsedHttpUrl, PublicBaseUrl, UrlError, parse_http_url,
};
