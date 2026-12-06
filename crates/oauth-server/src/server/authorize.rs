use crate::code::AuthCodeRecord;
use crate::pkce::CodeChallenge;
use crate::refined::{CanonicalResource, ClientId, ValidatedRedirectUri};
use crate::time::unix_now;

use super::types::{
    ApproveError, ApproveProof, AuthorizeError, AuthorizeParams, PendingAuthorize, RedirectLocation,
};
use super::{AuthServer, RegisteredClient, RegisteredEndpoint};

const MAX_STATE_BYTES: usize = 1024;
const MAX_SCOPE_BYTES: usize = 512;

impl AuthServer {
    /// Single canonical redirect builder enforcing Theorem O9: EVERY authorization response
    /// redirect (success `code` OR `error`) unconditionally appends exact `iss = public_base_url`.
    fn build_authorize_redirect(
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

    /// Validates an OAuth 2.1 `/authorize` request (Theorems O5, O6, O8, O9).
    ///
    /// - Unknown `client_id` or disallowed/invalid `redirect_uri` returns
    ///   [`AuthorizeError::Direct`] (MUST NOT redirect).
    /// - Any subsequent protocol error (`response_type`, PKCE `S256`, RFC 8707 `resource`,
    ///   `state`, `scope`) returns [`AuthorizeError::Redirect`] with a redirect URL that
    ///   already includes `error`, `error_description`, optional `state`, and mandatory `iss`.
    pub fn parse_authorize(
        &self,
        params: &AuthorizeParams,
    ) -> Result<PendingAuthorize, AuthorizeError> {
        let raw_client_id = params
            .client_id
            .as_deref()
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "missing client_id".to_owned(),
            })?;
        let client_id =
            ClientId::new(raw_client_id.to_owned()).map_err(|_| AuthorizeError::Direct {
                error: "invalid_request",
                description: "invalid client_id".to_owned(),
            })?;
        let client = self
            .clients_by_id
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
        let redirect_uri = client
            .redirect_uri_prefixes
            .iter()
            .find_map(|prefix| prefix.matches(raw_redirect).ok())
            .ok_or_else(|| AuthorizeError::Direct {
                error: "invalid_request",
                description: "redirect_uri is not allowed for this client".to_owned(),
            })?;

        let redirect_err = |error: &'static str, description: &str, state: Option<&str>| {
            AuthorizeError::Redirect {
                error,
                description: description.to_owned(),
                redirect_url: self.build_authorize_redirect(
                    &redirect_uri,
                    &[("error", error), ("error_description", description)],
                    state,
                ),
            }
        };

        // Validate `state` before echoing it into any redirect URL.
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

        let endpoint = self
            .resolve_authorize_endpoint(client, params.resource.as_deref())
            .map_err(|desc| redirect_err("invalid_target", desc, state_ref))?;

        let scope = match params.scope.as_deref() {
            Some(s) => {
                if s.len() > MAX_SCOPE_BYTES || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(redirect_err(
                        "invalid_scope",
                        "invalid scope parameter",
                        state_ref,
                    ));
                }
                Some(s.to_owned())
            }
            None => None,
        };

        Ok(PendingAuthorize {
            client_name: client.name.clone(),
            client_id: client.client_id.clone(),
            endpoint: endpoint.name.clone(),
            resource: endpoint.resource.clone(),
            redirect_uri,
            code_challenge,
            state,
            scope,
        })
    }

    fn resolve_authorize_endpoint<'a>(
        &'a self,
        client: &RegisteredClient,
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
            if !ep.allowed_clients.contains(&client.name) {
                return Err("client is not permitted for the requested resource");
            }
            return Ok(ep);
        }

        let mut permitted = self
            .endpoints
            .values()
            .filter(|ep| ep.allowed_clients.contains(&client.name));
        let Some(first) = permitted.next() else {
            return Err("client has no permitted endpoints");
        };
        if permitted.next().is_some() {
            return Err("resource parameter is required when client has multiple endpoints");
        }
        Ok(first)
    }

    /// Constant-time verification of `approve_token` minting the unforgeable [`ApproveProof`]
    /// capability required by [`AuthServer::approve`] (Theorem O3).
    pub fn verify_approver(&self, candidate_token: &str) -> Result<ApproveProof, ApproveError> {
        if self.approve_verifier.verify(candidate_token.as_bytes()) {
            Ok(ApproveProof::new())
        } else {
            Err(ApproveError::InvalidToken)
        }
    }

    /// Issues a single-use bounded authorization code and returns the redirect URL containing
    /// `code`, optional `state`, and mandatory RFC 9207 `iss` (Theorems O3, O7, O9).
    pub fn approve(
        &self,
        pending: &PendingAuthorize,
        proof: &ApproveProof,
    ) -> Result<RedirectLocation, ApproveError> {
        self.approve_at(pending, proof, unix_now())
    }

    pub(crate) fn approve_at(
        &self,
        pending: &PendingAuthorize,
        _proof: &ApproveProof,
        now_unix: u64,
    ) -> Result<RedirectLocation, ApproveError> {
        let record = AuthCodeRecord {
            client_name: pending.client_name.clone(),
            client_id: pending.client_id.clone(),
            endpoint: pending.endpoint.clone(),
            resource: pending.resource.clone(),
            redirect_uri: pending.redirect_uri.raw().to_owned(),
            code_challenge: pending.code_challenge.clone(),
            expires_at: 0,
        };
        let code = self
            .codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .issue(record, now_unix)
            .map_err(|e| ApproveError::Entropy(e.to_string()))?;

        Ok(self.build_authorize_redirect(
            &pending.redirect_uri,
            &[("code", code.as_str())],
            pending.state.as_deref(),
        ))
    }

    /// Builds an `access_denied` error redirect URL with optional `state` and mandatory
    /// RFC 9207 `iss` when the operator declines authorization (Theorem O9).
    pub fn deny(&self, pending: &PendingAuthorize) -> RedirectLocation {
        self.build_authorize_redirect(
            &pending.redirect_uri,
            &[
                ("error", "access_denied"),
                ("error_description", "authorization denied by operator"),
            ],
            pending.state.as_deref(),
        )
    }
}
