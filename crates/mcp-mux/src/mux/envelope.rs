//! Strict MCP `2026-07-28` and `2025-xx` HTTP header, protocol version, and `_meta` validation (§4.2, §4.4).

use http::Response;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

use crate::headers::{
    MCP_METHOD, MCP_NAME, MCP_PROTOCOL_VERSION, decode_http_header_value,
    expected_mcp_name_from_params, get_single_header, method_uses_mcp_name,
    validate_and_extract_mcp_param_headers,
};
use crate::protocol::{
    ClientProtocol, META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION, MuxBody, PROTOCOL_2025_03_26,
    client_capabilities_satisfy, err_header_mismatch, err_invalid_params,
    err_missing_required_client_capability, err_unsupported_protocol_version,
};

use super::McpMux;

pub(super) struct ValidatedEnvelope {
    pub(super) client_proto: ClientProtocol,
    pub(super) mcp_param_headers: Vec<(HeaderName, HeaderValue)>,
}

impl<T> McpMux<T> {
    pub(super) fn validate_envelope(
        &self,
        headers: &HeaderMap,
        method: &str,
        params: Option<&Value>,
        id_opt: &Option<Value>,
    ) -> Result<ValidatedEnvelope, Response<MuxBody>> {
        let err_id = id_opt.clone().unwrap_or(Value::Null);
        let allow_legacy = self.inner.snapshot.config.allow_legacy_2025;

        // 1. Reject duplicate MCP-Protocol-Version, Mcp-Method, or Mcp-Name headers (-32020, 400),
        //    and validate Mcp-Param-* uniqueness, count (<= 16), value length (<= 4096), and codec.
        let raw_version = get_single_header(headers, MCP_PROTOCOL_VERSION)
            .map_err(|e| err_header_mismatch(err_id.clone(), e.to_string()))?;
        let raw_method = get_single_header(headers, MCP_METHOD)
            .map_err(|e| err_header_mismatch(err_id.clone(), e.to_string()))?;
        let header_name_raw = get_single_header(headers, MCP_NAME)
            .map_err(|e| err_header_mismatch(err_id.clone(), e.to_string()))?;
        let mcp_param_headers = validate_and_extract_mcp_param_headers(headers)
            .map_err(|e| err_header_mismatch(err_id.clone(), e.to_string()))?;

        let header_version = match raw_version {
            Some(hv) => match hv.to_str() {
                Ok(s) => Some(s),
                Err(_) => {
                    return Err(err_header_mismatch(
                        err_id,
                        "MCP-Protocol-Version header is not valid ASCII",
                    ));
                }
            },
            None => None,
        };

        let header_method = match raw_method {
            Some(hv) => match hv.to_str() {
                Ok(s) => Some(s),
                Err(_) => {
                    return Err(err_header_mismatch(
                        err_id,
                        "Mcp-Method header is not valid ASCII",
                    ));
                }
            },
            None => None,
        };

        let meta_obj = params
            .and_then(Value::as_object)
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object);

        let body_version = meta_obj
            .and_then(|m| m.get(META_PROTOCOL_VERSION))
            .and_then(Value::as_str);

        // 2. Determine protocol generation and validate header/body version consistency.
        let client_proto = match (header_version, body_version) {
            (Some(hv), Some(bv)) => {
                if hv != bv {
                    return Err(err_header_mismatch(
                        err_id,
                        format!(
                            "MCP-Protocol-Version header ({hv}) does not match params._meta protocolVersion ({bv})"
                        ),
                    ));
                }
                match ClientProtocol::parse(hv) {
                    Some(p) => p,
                    None => {
                        return Err(err_unsupported_protocol_version(err_id, hv, allow_legacy));
                    }
                }
            }
            (Some(hv), None) => match ClientProtocol::parse(hv) {
                None => return Err(err_unsupported_protocol_version(err_id, hv, allow_legacy)),
                Some(ClientProtocol::V2026_07_28) => {
                    if id_opt.is_some() {
                        return Err(err_invalid_params(
                            err_id,
                            format!("missing required params._meta[\"{META_PROTOCOL_VERSION}\"]"),
                        ));
                    }
                    ClientProtocol::V2026_07_28
                }
                Some(v2025) => v2025,
            },
            (None, Some(bv)) => match ClientProtocol::parse(bv) {
                None => return Err(err_unsupported_protocol_version(err_id, bv, allow_legacy)),
                Some(ClientProtocol::V2026_07_28) => {
                    return Err(err_header_mismatch(
                        err_id,
                        "missing required MCP-Protocol-Version header for 2026-07-28 request",
                    ));
                }
                Some(v2025) => v2025,
            },
            (None, None) => {
                if header_method.is_some() || header_name_raw.is_some() {
                    return Err(err_header_mismatch(
                        err_id,
                        "missing required MCP-Protocol-Version header",
                    ));
                }
                ClientProtocol::V2025(PROTOCOL_2025_03_26)
            }
        };

        // 3. Enforce allow_legacy_2025 knob (§4.4): reject any 2025-xx request with -32022 (HTTP 400).
        if !client_proto.is_2026() && !allow_legacy {
            let requested = header_version
                .or(body_version)
                .or_else(|| {
                    params
                        .and_then(Value::as_object)
                        .and_then(|p| p.get("protocolVersion"))
                        .and_then(Value::as_str)
                })
                .unwrap_or(client_proto.as_str());
            return Err(err_unsupported_protocol_version(err_id, requested, false));
        }

        if client_proto.is_2026() {
            // Mcp-Method MUST match JSON-RPC method.
            if header_method != Some(method) {
                return Err(err_header_mismatch(
                    err_id,
                    format!(
                        "Mcp-Method header ({header_method:?}) does not match body method ({method})"
                    ),
                ));
            }

            // Required _meta fields on 2026-07-28 requests.
            if id_opt.is_some() {
                let Some(client_caps) = meta_obj
                    .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
                    .and_then(Value::as_object)
                else {
                    return Err(err_invalid_params(
                        err_id,
                        format!(
                            "missing required params._meta[\"{META_CLIENT_CAPABILITIES}\"] object"
                        ),
                    ));
                };

                if let Some(ref req_caps) = self.inner.snapshot.config.required_client_capabilities
                    && !client_capabilities_satisfy(client_caps, req_caps)
                {
                    return Err(err_missing_required_client_capability(
                        err_id,
                        Value::Object(req_caps.clone()),
                    ));
                }
            }

            // Mcp-Name MUST be present, canonical Base64 if sentinel-encoded, and match body target
            // ONLY for tools/call (params.name), prompts/get (params.name), resources/read (params.uri).
            if method_uses_mcp_name(method) {
                let Some(expected) = expected_mcp_name_from_params(method, params) else {
                    return Err(err_invalid_params(
                        err_id,
                        format!("missing target parameter for {method}"),
                    ));
                };
                let Some(raw_name) = header_name_raw else {
                    return Err(err_header_mismatch(
                        err_id,
                        format!("missing required Mcp-Name header for {method}"),
                    ));
                };
                let decoded = decode_http_header_value(raw_name).map_err(|e| {
                    err_header_mismatch(err_id.clone(), format!("invalid Mcp-Name header: {e}"))
                })?;
                if decoded != expected {
                    return Err(err_header_mismatch(
                        err_id,
                        "Mcp-Name header does not match request body parameter",
                    ));
                }
            } else if header_name_raw.is_some() {
                return Err(err_header_mismatch(
                    err_id,
                    format!("unexpected Mcp-Name header for method {method}"),
                ));
            }
        } else {
            // 2025-xx compat (SEC-L04): if Mcp-Method or Mcp-Name is explicitly provided,
            // strictly enforce canonical Base64 validation and body consistency (rejecting
            // unexpected Mcp-Name or missing/mismatched body target with -32020).
            if let Some(hm) = header_method
                && hm != method
            {
                return Err(err_header_mismatch(
                    err_id,
                    format!("Mcp-Method header ({hm}) does not match body method ({method})"),
                ));
            }
            if let Some(raw_name) = header_name_raw {
                if !method_uses_mcp_name(method) {
                    return Err(err_header_mismatch(
                        err_id,
                        format!("unexpected Mcp-Name header for method {method}"),
                    ));
                }
                let decoded = decode_http_header_value(raw_name).map_err(|e| {
                    err_header_mismatch(err_id.clone(), format!("invalid Mcp-Name header: {e}"))
                })?;
                let Some(expected) = expected_mcp_name_from_params(method, params) else {
                    return Err(err_header_mismatch(
                        err_id,
                        format!("Mcp-Name header present but body missing target for {method}"),
                    ));
                };
                if decoded != expected {
                    return Err(err_header_mismatch(
                        err_id,
                        "Mcp-Name header does not match request body parameter",
                    ));
                }
            }
        }

        Ok(ValidatedEnvelope {
            client_proto,
            mcp_param_headers,
        })
    }
}
