//! Stateless TV-Login `/authorize`, `/authorize/poll`, and operator `approve_code` methods.

use gateway_core::{ClientId, EndpointName, UnixSecs};

use crate::capability::{OperatorProof, RedirectLocation};
use crate::code::AuthCodeRecord;
use crate::crypto::{encode_lower_hex, random_bytes, random_urlsafe};
use crate::flow::{
    APPROVAL_GRACE_TTL_SECS, ApprovalError, ApprovalReceipt, BegunFlow, CancelledFlow, FlowError,
    FlowId, FlowNonce, FlowPayload, FlowStatus, MatchedKey, PollOutcome, approved_digest,
    derive_confirmation_code, hash_flow_nonce, mint_flow_token, normalize_confirmation_code,
    verify_flow_nonce, verify_flow_token,
};
use crate::pkce::CodeChallenge;
use crate::uri::{CanonicalResource, ValidatedRedirectUri};

use super::types::{AuthorizeError, AuthorizeParams};
use super::{AuthConfigSnapshot, AuthServer, RegisteredClient, RegisteredEndpoint};

const MAX_STATE_BYTES: usize = 1024;
const MAX_SCOPE_BYTES: usize = 512;

impl AuthConfigSnapshot {
    /// Single canonical redirect builder guaranteeing EVERY authorization redirect URL
    /// (success, error, expired, cancelled) carries exact RFC 9207 `iss = public_base_url`.
    pub(super) fn build_authorize_redirect(
        &self,
        redirect_uri: &ValidatedRedirectUri,
        params: &[(&str, &str)],
        state: Option<&str>,
    ) -> RedirectLocation {
        let mut url = redirect_uri.as_url().clone();
        {
            let mut pairs = url.query_pairs_mut();
            for &(k, v) in params {
                pairs.append_pair(k, v);
            }
            if let Some(s) = state {
                pairs.append_pair("state", s);
            }
            pairs.append_pair("iss", self.issuer());
        }
        RedirectLocation::new(url.into())
    }

    pub(super) fn match_client_redirect_uri(
        &self,
        client: &RegisteredClient,
        raw_redirect: &str,
    ) -> Option<ValidatedRedirectUri> {
        client
            .redirect_uris
            .iter()
            .find_map(|reg| reg.matches(raw_redirect).ok())
    }

    fn resolve_authorize_endpoint<'a>(
        &'a self,
        client_id: &ClientId,
        raw_resource: Option<&str>,
    ) -> Result<&'a RegisteredEndpoint, &'static str> {
        if let Some(raw) = raw_resource {
            let canon =
                CanonicalResource::parse(raw).map_err(|_| "invalid RFC 8707 resource parameter")?;
            let ep = self
                .endpoints
                .values()
                .find(|ep| ep.resource == canon)
                .ok_or("unknown resource target")?;
            if !ep.allowed_clients.contains(client_id) {
                return Err("client is not permitted for the requested resource");
            }
            return Ok(ep);
        }

        let mut permitted = self
            .endpoints
            .values()
            .filter(|ep| ep.allowed_clients.contains(client_id));
        let Some(first) = permitted.next() else {
            return Err("client has no permitted endpoints");
        };
        if permitted.next().is_some() {
            return Err("resource parameter is required when client has multiple endpoints");
        }
        Ok(first)
    }

    fn flow_key_for(&self, matched: MatchedKey) -> Result<&[u8; 32], FlowError> {
        match matched {
            MatchedKey::Primary => Ok(self.primary_keys.k_flow()),
            MatchedKey::Previous => self
                .previous_keys
                .as_ref()
                .map(|k| k.k_flow())
                .ok_or(FlowError::InvalidOrMismatch),
        }
    }
}

struct VerifiedFlowContext<'a> {
    payload: FlowPayload,
    flow_id: FlowId,
    endpoint: &'a RegisteredEndpoint,
    redirect_uri: ValidatedRedirectUri,
    code_challenge: CodeChallenge,
    confirmation_code: String,
    approval_digest: [u8; 32],
}

impl AuthServer {
    /// Begins a stateless TV-Login `/authorize` flow (**ZERO server RAM written**, B-1/B-2/M-1).
    ///
    /// - Unknown `client_id` or disallowed/invalid `redirect_uri` returns [`AuthorizeError::Direct`]
    ///   (Layer 2 MUST return `400` and MUST NOT redirect).
    /// - Subsequent protocol errors (`state`, `response_type`, PKCE `S256`, RFC 8707 `resource`,
    ///   `scope`) return [`AuthorizeError::Redirect`] carrying `iss = public_base_url`.
    /// - On success, mints a signed `flow_token`, 128-bit `flow_id`, 256-bit `flow_nonce`, and
    ///   50-bit Crockford Base32 confirmation code `XXXXX-XXXXX` without touching any RAM table.
    pub fn begin_authorize(
        &self,
        params: &AuthorizeParams,
        now: UnixSecs,
    ) -> Result<BegunFlow, AuthorizeError> {
        let cfg = &self.config;

        let raw_client_id = params
            .client_id
            .as_deref()
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "missing client_id".to_owned(),
            })?;
        let client_id = ClientId::parse(raw_client_id).map_err(|_| AuthorizeError::Direct {
            error: "invalid_request",
            description: "invalid client_id".to_owned(),
        })?;
        let client = cfg
            .clients
            .get(&client_id)
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "unknown client_id".to_owned(),
            })?;

        let raw_redirect =
            params
                .redirect_uri
                .as_deref()
                .ok_or_else(|| AuthorizeError::Direct {
                    error: "invalid_request",
                    description: "missing redirect_uri".to_owned(),
                })?;
        let redirect_uri = cfg
            .match_client_redirect_uri(client, raw_redirect)
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "redirect_uri is not allowed for this client".to_owned(),
            })?;

        let redirect_err = |error: &'static str, description: &str, state: Option<&str>| {
            AuthorizeError::Redirect {
                error,
                description: description.to_owned(),
                redirect_url: cfg.build_authorize_redirect(
                    &redirect_uri,
                    &[("error", error), ("error_description", description)],
                    state,
                ),
            }
        };

        // Validate `state` before echoing it into any redirect URL or embedding it in flow_token.
        let state = match params.state.as_deref() {
            Some(s) => {
                if s.len() > MAX_STATE_BYTES || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(redirect_err(
                        "invalid_request",
                        "invalid state parameter",
                        None,
                    ));
                }
                Some(s.to_owned())
            }
            None => None,
        };
        let state_ref = state.as_deref();

        match params.response_type.as_deref() {
            Some("code") => {}
            None => {
                return Err(redirect_err(
                    "invalid_request",
                    "missing response_type",
                    state_ref,
                ));
            }
            Some(_) => {
                return Err(redirect_err(
                    "unsupported_response_type",
                    "only response_type=code is supported",
                    state_ref,
                ));
            }
        }

        let code_challenge = CodeChallenge::parse(
            params.code_challenge_method.as_deref(),
            params.code_challenge.as_deref(),
        )
        .map_err(|e| redirect_err("invalid_request", &e.to_string(), state_ref))?;

        let endpoint = cfg
            .resolve_authorize_endpoint(&client.client_id, params.resource.as_deref())
            .map_err(|desc| redirect_err("invalid_target", desc, state_ref))?;

        // Validate `scope` syntax if provided, but NEVER display client-supplied free text in UI.
        if let Some(s) = params.scope.as_deref()
            && (s.len() > MAX_SCOPE_BYTES || s.bytes().any(|b| b < 0x20 || b == 0x7f))
        {
            return Err(redirect_err(
                "invalid_scope",
                "invalid scope parameter",
                state_ref,
            ));
        }

        let fid_bytes = random_bytes::<16>().map_err(|e| AuthorizeError::Entropy(e.to_string()))?;
        let flow_id =
            FlowId::from_hex32(encode_lower_hex(&fid_bytes)).expect("16 bytes -> 32 hex chars");
        let flow_nonce_str =
            random_urlsafe(32).map_err(|e| AuthorizeError::Entropy(e.to_string()))?;
        let nonce_hash = hash_flow_nonce(flow_nonce_str.as_str());
        let expires_at = now.saturating_add(cfg.tv_login_ttl_secs);

        let payload = FlowPayload {
            fid: flow_id.as_str().to_owned(),
            cid: client.client_id.clone(),
            ep: endpoint.name.clone(),
            redir: redirect_uri.raw().to_owned(),
            chal: code_challenge.as_str().to_owned(),
            state,
            exp: expires_at.as_u64(),
            nonce_hash,
        };
        let flow_token = mint_flow_token(cfg.primary_keys.k_flow(), &payload);
        let confirmation_code = derive_confirmation_code(
            cfg.primary_keys.k_flow(),
            &flow_token,
            flow_nonce_str.as_str(),
        );
        let cookie_name = cfg.flow_cookie_name(&flow_id);
        let cookie_max_age_secs = cfg
            .tv_login_ttl_secs
            .saturating_add(APPROVAL_GRACE_TTL_SECS);

        Ok(BegunFlow {
            flow_id,
            flow_nonce: FlowNonce::new(flow_nonce_str),
            flow_token,
            confirmation_code,
            cookie_name,
            cookie_max_age_secs,
            client_id: client.client_id.clone(),
            endpoint: endpoint.name.clone(),
            redirect_uri: redirect_uri.raw().to_owned(),
            expires_at,
        })
    }

    /// Verifies `flow_token` MAC (primary or optional previous `k_flow`) and extracts its
    /// [`FlowId`] so Layer 2 can look up the matching per-flow cookie without mutating state.
    pub fn verify_flow_id(&self, flow_token: &str) -> Result<FlowId, FlowError> {
        let (_, flow_id, _) = verify_flow_token(
            &self.config.primary_keys,
            self.config.previous_keys.as_ref(),
            flow_token,
        )?;
        Ok(flow_id)
    }

    /// Records a single-use operator approval in the bounded `ApprovedTable` (max 16 live entries,
    /// fresh 120s redemption TTL from approval time).
    ///
    /// Statically requires an unforgeable [`OperatorProof`] (Invariant C2, B-1).
    pub fn approve_code(
        &self,
        _proof: &OperatorProof,
        raw_code: &str,
        client_id: &ClientId,
        endpoint: &EndpointName,
        now: UnixSecs,
    ) -> Result<ApprovalReceipt, ApprovalError> {
        let canonical_code = normalize_confirmation_code(raw_code)?;
        if !self.config.clients.contains_key(client_id) {
            return Err(ApprovalError::UnknownClient);
        }
        let ep = self
            .config
            .endpoints
            .get(endpoint)
            .ok_or(ApprovalError::UnknownEndpoint)?;
        if !ep.allowed_clients.contains(client_id) {
            return Err(ApprovalError::ClientNotAuthorized);
        }

        let digest = approved_digest(
            &self.runtime.boot_table_key,
            &canonical_code,
            client_id,
            endpoint,
        );
        let expires_at = self
            .runtime
            .approved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(digest, now)?;

        Ok(ApprovalReceipt {
            client_id: client_id.clone(),
            endpoint: endpoint.clone(),
            expires_at,
        })
    }

    /// Clears all pending entries in `ApprovedTable` (requires `&OperatorProof`).
    pub fn clear_pending_approvals(&self, _proof: &OperatorProof) -> usize {
        self.runtime
            .approved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear()
    }

    /// Returns the number of currently unexpired entries in `ApprovedTable`
    /// (requires `&OperatorProof`).
    pub fn pending_approval_count(&self, _proof: &OperatorProof, now: UnixSecs) -> usize {
        self.runtime
            .approved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .live_count(now)
    }

    fn verify_flow_context(
        &self,
        flow_token: &str,
        cookie_flow_nonce: &str,
    ) -> Result<VerifiedFlowContext<'_>, FlowError> {
        let cfg = &self.config;
        let (payload, flow_id, matched_key) =
            verify_flow_token(&cfg.primary_keys, cfg.previous_keys.as_ref(), flow_token)?;

        if !verify_flow_nonce(&payload, cookie_flow_nonce) {
            return Err(FlowError::InvalidOrMismatch);
        }

        let client = cfg
            .clients
            .get(&payload.cid)
            .ok_or(FlowError::ClientNotAuthorized)?;
        let redirect_uri = cfg
            .match_client_redirect_uri(client, &payload.redir)
            .ok_or(FlowError::InvalidOrMismatch)?;
        let endpoint = cfg
            .endpoints
            .get(&payload.ep)
            .filter(|ep| ep.allowed_clients.contains(&client.client_id))
            .ok_or(FlowError::ClientNotAuthorized)?;
        let code_challenge = CodeChallenge::parse_s256_challenge(&payload.chal)
            .map_err(|_| FlowError::InvalidOrMismatch)?;

        let k_flow = cfg.flow_key_for(matched_key)?;
        let confirmation_code = derive_confirmation_code(k_flow, flow_token, cookie_flow_nonce);
        let approval_digest = approved_digest(
            &self.runtime.boot_table_key,
            &confirmation_code,
            &payload.cid,
            &payload.ep,
        );

        Ok(VerifiedFlowContext {
            payload,
            flow_id,
            endpoint,
            redirect_uri,
            code_challenge,
            confirmation_code,
            approval_digest,
        })
    }

    /// Read-only TV-Login inspection (NEVER consumes `ApprovedTable` or mints an `AuthCode`).
    ///
    /// Use this for speculative prefetch/prerender `GET` requests (`Sec-Purpose: prefetch` /
    /// `Purpose: prefetch`) so prefetching cannot burn an operator approval.
    ///
    /// On [`FlowError::InvalidOrMismatch`], Layer 2 MUST NOT delete or alter any browser cookies.
    pub fn peek_flow(
        &self,
        flow_token: &str,
        cookie_flow_nonce: &str,
        now: UnixSecs,
    ) -> Result<FlowStatus, FlowError> {
        let ctx = self.verify_flow_context(flow_token, cookie_flow_nonce)?;
        let flow_exp = UnixSecs::new(ctx.payload.exp);
        let hard_exp = flow_exp.saturating_add(APPROVAL_GRACE_TTL_SECS);

        if now >= hard_exp {
            let redirect_url = self.config.build_authorize_redirect(
                &ctx.redirect_uri,
                &[
                    ("error", "access_denied"),
                    ("error_description", "approval_expired"),
                ],
                ctx.payload.state.as_deref(),
            );
            return Ok(FlowStatus::Expired {
                flow_id: ctx.flow_id,
                redirect_url,
            });
        }

        let is_approved = self
            .runtime
            .approved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&ctx.approval_digest, now);

        if is_approved {
            return Ok(FlowStatus::ApprovedReady {
                flow_id: ctx.flow_id,
                client_id: ctx.payload.cid,
                endpoint: ctx.payload.ep,
                redirect_uri: ctx.payload.redir,
                confirmation_code: ctx.confirmation_code,
            });
        }

        if now >= flow_exp {
            let redirect_url = self.config.build_authorize_redirect(
                &ctx.redirect_uri,
                &[
                    ("error", "access_denied"),
                    ("error_description", "approval_expired"),
                ],
                ctx.payload.state.as_deref(),
            );
            return Ok(FlowStatus::Expired {
                flow_id: ctx.flow_id,
                redirect_url,
            });
        }

        Ok(FlowStatus::Pending {
            flow_id: ctx.flow_id,
            client_id: ctx.payload.cid,
            endpoint: ctx.payload.ep,
            redirect_uri: ctx.payload.redir,
            confirmation_code: ctx.confirmation_code,
            expires_in_secs: flow_exp.elapsed_since(now),
        })
    }

    /// Inspects a TV-Login flow and, when approved, atomically consumes the `ApprovedTable`
    /// entry and mints a single-use `AuthCode` in `CodeTable`.
    ///
    /// - If `now < flow.exp + 120s` and a live approval matches `(code, client_id, endpoint)`:
    ///   consumes the approval, issues a 60s `AuthCode`, and returns [`PollOutcome::Approved`]
    ///   carrying `303 redirect_uri?code=...&state=...&iss=...`.
    /// - If unapproved and `now >= flow.exp` (or `now >= flow.exp + 120s`): returns
    ///   [`PollOutcome::Expired`] carrying `303 redirect_uri?error=access_denied&...&iss=...`.
    /// - Otherwise returns [`PollOutcome::Pending`] with the re-derived 50-bit confirmation code.
    /// - On [`FlowError::InvalidOrMismatch`], mutates NOTHING (Layer 2 MUST NOT delete cookies).
    pub fn redeem_flow(
        &self,
        flow_token: &str,
        cookie_flow_nonce: &str,
        now: UnixSecs,
    ) -> Result<PollOutcome, FlowError> {
        let ctx = self.verify_flow_context(flow_token, cookie_flow_nonce)?;
        let flow_exp = UnixSecs::new(ctx.payload.exp);
        let hard_exp = flow_exp.saturating_add(APPROVAL_GRACE_TTL_SECS);

        if now >= hard_exp {
            let redirect_url = self.config.build_authorize_redirect(
                &ctx.redirect_uri,
                &[
                    ("error", "access_denied"),
                    ("error_description", "approval_expired"),
                ],
                ctx.payload.state.as_deref(),
            );
            return Ok(PollOutcome::Expired {
                flow_id: ctx.flow_id,
                redirect_url,
            });
        }

        let consumed = self
            .runtime
            .approved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(&ctx.approval_digest, now);

        if consumed {
            let record = AuthCodeRecord {
                client_id: ctx.payload.cid,
                endpoint: ctx.payload.ep,
                resource: ctx.endpoint.resource.clone(),
                redirect_uri: ctx.payload.redir,
                code_challenge: ctx.code_challenge,
                expires_at: UnixSecs::EPOCH,
            };
            let code = self
                .runtime
                .codes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .issue(&self.runtime.boot_table_key, record, now)
                .map_err(|e| FlowError::Entropy(e.to_string()))?;

            let redirect_url = self.config.build_authorize_redirect(
                &ctx.redirect_uri,
                &[("code", code.as_str())],
                ctx.payload.state.as_deref(),
            );
            return Ok(PollOutcome::Approved {
                flow_id: ctx.flow_id,
                redirect_url,
            });
        }

        if now >= flow_exp {
            let redirect_url = self.config.build_authorize_redirect(
                &ctx.redirect_uri,
                &[
                    ("error", "access_denied"),
                    ("error_description", "approval_expired"),
                ],
                ctx.payload.state.as_deref(),
            );
            return Ok(PollOutcome::Expired {
                flow_id: ctx.flow_id,
                redirect_url,
            });
        }

        Ok(PollOutcome::Pending {
            flow_id: ctx.flow_id,
            client_id: ctx.payload.cid,
            endpoint: ctx.payload.ep,
            redirect_uri: ctx.payload.redir,
            confirmation_code: ctx.confirmation_code,
            expires_in_secs: flow_exp.elapsed_since(now),
        })
    }

    /// Cancels a TV-Login flow after verifying `flow_token` and `cookie_flow_nonce`.
    ///
    /// Removes any matching pending entry from `ApprovedTable` (preventing lingering entries),
    /// never mints an authorization code, and returns an `access_denied` [`RedirectLocation`]
    /// carrying optional `state` and mandatory RFC 9207 `iss`.
    pub fn cancel_flow(
        &self,
        flow_token: &str,
        cookie_flow_nonce: &str,
        now: UnixSecs,
    ) -> Result<CancelledFlow, FlowError> {
        let cfg = &self.config;
        let (payload, flow_id, matched_key) =
            verify_flow_token(&cfg.primary_keys, cfg.previous_keys.as_ref(), flow_token)?;
        if !verify_flow_nonce(&payload, cookie_flow_nonce) {
            return Err(FlowError::InvalidOrMismatch);
        }

        let client = cfg
            .clients
            .get(&payload.cid)
            .ok_or(FlowError::InvalidOrMismatch)?;
        let redirect_uri = cfg
            .match_client_redirect_uri(client, &payload.redir)
            .ok_or(FlowError::InvalidOrMismatch)?;

        // Clean up any matching approval if the operator happened to approve right before cancel.
        if let Ok(k_flow) = cfg.flow_key_for(matched_key) {
            let code = derive_confirmation_code(k_flow, flow_token, cookie_flow_nonce);
            let digest = approved_digest(
                &self.runtime.boot_table_key,
                &code,
                &payload.cid,
                &payload.ep,
            );
            let _ = self
                .runtime
                .approved
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(&digest, now);
        }

        let redirect_url = cfg.build_authorize_redirect(
            &redirect_uri,
            &[
                ("error", "access_denied"),
                ("error_description", "authorization_cancelled"),
            ],
            payload.state.as_deref(),
        );
        Ok(CancelledFlow {
            flow_id,
            redirect_url,
        })
    }
}
