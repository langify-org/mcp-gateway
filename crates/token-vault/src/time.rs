use std::time::{SystemTime, UNIX_EPOCH};

use gateway_core::UnixSecs;

pub(crate) fn unix_now() -> UnixSecs {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    UnixSecs::new(secs)
}
