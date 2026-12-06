//! OAuth 2.1 `POST /token` (`authorization_code` + `refresh_token`) and client authentication.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use gateway_core::{ClientId, EndpointName, GrantId, UnixSecs};
use zeroize::Zeroizing;

use crate::code::{AuthCodeRecord, CodeTakeError};
use crate::crypto::random_bytes;
use crate::token::{self, AccessTokenKind, RefreshTokenKind, TokenMintParams};
use crate::uri::CanonicalResource;

use super::types::{TokenError, TokenRequest, TokenResponse};
use super::{AuthServer, RegisteredClient};

impl AuthServer {
    fn take_code(&self, code: &str, now: UnixSecs) -> Result<AuthCodeRecord, CodeTakeError> {
        self.runtime
            .codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(&self.runtime.boot_table_key, code, now)
    }

    /// Executes OAuth 2.1 `POST /token` (`authorization_code` and `refresh_token` grants)
    /// with dual client auth (`client_secret_basic` / `client_secret_post`), unconditional
    /// single-use code burning, PKCE `S256` verification, RFC 8707 audience binding, and
    /// Token v2 issuance/refresh (M-3, M-4, M-9).
    pub fn exchange_token(
        &self,
        req: TokenRequest,
        now: UnixSecs,
    ) -> Result<TokenResponse, TokenError> {
        // Unconditionally burn any presented authorization code on EVERY authorization_code
        // attempt BEFORE client auth or parameter checks can fail.
        let consumed_code = if req.grant_type.as_deref() == Some("authorization_code") {
            req.code
                .as_deref()
                .filter(|c| !c.is_empty())
                .map(|c| self.take_code(c, now))
        } else {
            None
        };

        let client = self.authenticate_token_client(&req)?;

        match req.grant_type.as_deref() {
            Some("authorization_code") => {
                self.exchange_authorization_code(client, &req, consumed_code, now)
            }
            Some("refresh_token") => self.exchange_refresh_token(client, &req, now),
            None => Err(TokenError::InvalidRequest {
                description: "missing grant_type",
            }),
            Some(_) => Err(TokenError::UnsupportedGrantType {
                description: "supported grant types: authorization_code, refresh_token",
            }),
        }
    }

    fn authenticate_token_client(
        &self,
        req: &TokenRequest,
    ) -> Result<&RegisteredClient, TokenError> {
        let cfg = &self.config;
        match (
            req.authorization_header.as_deref(),
            req.client_secret.as_deref(),
        ) {
            // RFC 6749 §2.3: client MUST NOT use more than one authentication method.
            (Some(_), Some(_)) => Err(TokenError::InvalidRequest {
                description: "multiple client authentication methods provided",
            }),
            (Some(auth_hdr), None) => {
                let creds = parse_basic_auth(auth_hdr).ok_or(TokenError::InvalidClient {
                    description: "invalid HTTP Basic client credentials",
                    used_basic_auth: true,
                })?;

                if let Some(body_cid) = req.client_id.as_deref()
                    && body_cid != creds.decoded_id.as_str()
                    && body_cid != creds.raw_id.as_str()
                {
                    return Err(TokenError::InvalidRequest {
                        description: "client_id in body does not match Basic auth client_id",
                    });
                }

                let client = cfg
                    .clients
                    .get(creds.decoded_id.as_str())
                    .or_else(|| cfg.clients.get(creds.raw_id.as_str()));

                let verified = match client {
                    Some(c) => {
                        let dec_ok = c.secret_verifier.verify(creds.decoded_secret.as_bytes());
                        let raw_ok = if creds.raw_secret.as_str() != creds.decoded_secret.as_str() {
                            c.secret_verifier.verify(creds.raw_secret.as_bytes())
                        } else {
                            false
                        };
                        dec_ok || raw_ok
                    }
                    None => {
                        let _ = cfg
                            .dummy_client_verifier
                            .verify(creds.decoded_secret.as_bytes());
                        false
                    }
                };

                if verified {
                    Ok(client.expect("verified implies registered client"))
                } else {
                    Err(TokenError::InvalidClient {
                        description: "invalid client credentials",
                        used_basic_auth: true,
                    })
                }
            }
            (None, Some(secret)) => {
                let cid = req.client_id.as_deref().filter(|s| !s.is_empty()).ok_or(
                    TokenError::InvalidClient {
                        description: "missing client_id",
                        used_basic_auth: false,
                    },
                )?;
                let client = cfg.clients.get(cid);
                let verified = match client {
                    Some(c) => c.secret_verifier.verify(secret.as_bytes()),
                    None => {
                        let _ = cfg.dummy_client_verifier.verify(secret.as_bytes());
                        false
                    }
                };
                if verified {
                    Ok(client.expect("verified implies registered client"))
                } else {
                    Err(TokenError::InvalidClient {
                        description: "invalid client credentials",
                        used_basic_auth: false,
                    })
                }
            }
            (None, None) => Err(TokenError::InvalidClient {
                description: "missing client authentication",
                used_basic_auth: false,
            }),
        }
    }

    fn exchange_authorization_code(
        &self,
        client: &RegisteredClient,
        req: &TokenRequest,
        consumed_code: Option<Result<AuthCodeRecord, CodeTakeError>>,
        now: UnixSecs,
    ) -> Result<TokenResponse, TokenError> {
        let code_res = consumed_code.ok_or(TokenError::InvalidRequest {
            description: "missing code",
        })?;
        let redirect_uri = req
            .redirect_uri
            .as_deref()
            .ok_or(TokenError::InvalidRequest {
                description: "missing redirect_uri",
            })?;
        let code_verifier = req
            .code_verifier
            .as_deref()
            .ok_or(TokenError::InvalidRequest {
                description: "missing code_verifier",
            })?;

        let record = code_res.map_err(|_| TokenError::InvalidGrant {
            description: "invalid, expired, or already-used authorization code",
        })?;

        if record.client_id != client.client_id {
            return Err(TokenError::InvalidGrant {
                description: "authorization code was issued to another client",
            });
        }
        // OAuth 2.1 / RFC 6749 §4.1.3: redirect_uri presented in /authorize must match verbatim.
        if record.redirect_uri != redirect_uri {
            return Err(TokenError::InvalidGrant {
                description: "redirect_uri mismatch",
            });
        }
        if let Some(raw_res) = req.resource.as_deref() {
            let requested =
                CanonicalResource::parse(raw_res).map_err(|_| TokenError::InvalidTarget {
                    description: "invalid RFC 8707 resource parameter",
                })?;
            if requested != record.resource {
                return Err(TokenError::InvalidTarget {
                    description: "resource does not match authorized target",
                });
            }
        }
        if !record.code_challenge.verify_verifier(code_verifier) {
            return Err(TokenError::InvalidGrant {
                description: "PKCE code_verifier verification failed",
            });
        }
        let ep = self
            .config
            .endpoints
            .get(&record.endpoint)
            .filter(|ep| {
                ep.resource == record.resource && ep.allowed_clients.contains(&client.client_id)
            })
            .ok_or(TokenError::InvalidTarget {
                description: "client is no longer authorized for this resource",
            })?;

        let gid_bytes = random_bytes::<16>().map_err(|e| TokenError::ServerError {
            description: format!("CSPRNG failure: {e}"),
        })?;
        let gid = GrantId::from_bytes(gid_bytes);
        let generation = self
            .config
            .effective_revocation_epoch(&client.client_id, &ep.name);

        Ok(self.mint_token_pair(
            &client.client_id,
            &ep.name,
            &ep.resource,
            generation,
            &gid,
            now,
            now,
        ))
    }

    fn exchange_refresh_token(
        &self,
        client: &RegisteredClient,
        req: &TokenRequest,
        now: UnixSecs,
    ) -> Result<TokenResponse, TokenError> {
        let cfg = &self.config;
        let raw_rt = req
            .refresh_token
            .as_deref()
            .ok_or(TokenError::InvalidRequest {
                description: "missing refresh_token",
            })?;

        let rt = token::verify::<RefreshTokenKind>(
            &cfg.primary_keys,
            cfg.previous_keys.as_ref(),
            raw_rt,
            now,
            cfg.max_grant_lifetime_secs,
        )
        .map_err(|_| TokenError::InvalidGrant {
            description: "invalid or expired refresh_token",
        })?;

        if rt.cid != client.client_id {
            return Err(TokenError::InvalidGrant {
                description: "refresh_token was issued to another client",
            });
        }

        let grant_ceiling = rt.orig_iat.saturating_add(cfg.max_grant_lifetime_secs);
        if now >= grant_ceiling {
            return Err(TokenError::InvalidGrant {
                description: "grant maximum lifetime reached; re-authorization required",
            });
        }

        let ep = cfg
            .endpoints
            .get(&rt.ep)
            .filter(|ep| ep.resource == rt.aud && ep.allowed_clients.contains(&client.client_id))
            .ok_or(TokenError::InvalidGrant {
                description: "client is no longer authorized for this endpoint",
            })?;

        if let Some(raw_res) = req.resource.as_deref() {
            let requested =
                CanonicalResource::parse(raw_res).map_err(|_| TokenError::InvalidTarget {
                    description: "invalid RFC 8707 resource parameter",
                })?;
            if requested != ep.resource {
                return Err(TokenError::InvalidTarget {
                    description: "resource does not match refresh_token audience",
                });
            }
        }

        let eff_epoch = cfg.effective_revocation_epoch(&client.client_id, &ep.name);
        if rt.generation < eff_epoch {
            return Err(TokenError::InvalidGrant {
                description: "grant has been revoked",
            });
        }

        let new_gen = rt.generation.max(eff_epoch);
        Ok(self.mint_token_pair(
            &client.client_id,
            &ep.name,
            &ep.resource,
            new_gen,
            &rt.gid,
            now,
            rt.orig_iat,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_token_pair(
        &self,
        cid: &ClientId,
        ep: &EndpointName,
        aud: &CanonicalResource,
        generation: u64,
        gid: &GrantId,
        now: UnixSecs,
        orig_iat: UnixSecs,
    ) -> TokenResponse {
        let cfg = &self.config;
        let grant_ceiling = orig_iat.saturating_add(cfg.max_grant_lifetime_secs);
        let at_exp = now
            .saturating_add(cfg.access_token_ttl_secs)
            .min(grant_ceiling);
        let rt_exp = now
            .saturating_add(cfg.refresh_token_ttl_secs)
            .min(grant_ceiling);
        let expires_in = at_exp.elapsed_since(now);

        let access_token = token::mint::<AccessTokenKind>(
            &cfg.primary_keys,
            TokenMintParams {
                cid,
                ep,
                aud,
                generation,
                gid,
                iat: now,
                orig_iat,
                exp: at_exp,
            },
        );
        let refresh_token = token::mint::<RefreshTokenKind>(
            &cfg.primary_keys,
            TokenMintParams {
                cid,
                ep,
                aud,
                generation,
                gid,
                iat: now,
                orig_iat,
                exp: rt_exp,
            },
        );
        TokenResponse::new(access_token, expires_in, refresh_token)
    }
}

struct BasicCredentials {
    raw_id: Zeroizing<String>,
    raw_secret: Zeroizing<String>,
    decoded_id: Zeroizing<String>,
    decoded_secret: Zeroizing<String>,
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes an RFC 6749 §2.3.1 `application/x-www-form-urlencoded` credential component
/// (`+` -> `' '`, `%XX` -> byte) strictly inside pre-sized `Zeroizing` buffers so plaintext
/// `client_secret` is never copied into unzeroized heap allocations.
fn form_urldecode_component(raw: &str) -> Zeroizing<String> {
    let bytes = raw.as_bytes();
    let mut decoded_bytes = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'+' {
            decoded_bytes.push(b' ');
            i += 1;
        } else if b == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            decoded_bytes.push((hi << 4) | lo);
            i += 3;
        } else {
            decoded_bytes.push(b);
            i += 1;
        }
    }

    match std::str::from_utf8(&decoded_bytes) {
        Ok(s) => {
            let mut out = Zeroizing::new(String::with_capacity(s.len()));
            out.push_str(s);
            out
        }
        Err(_) => {
            let needed: usize = decoded_bytes
                .utf8_chunks()
                .map(|c| {
                    c.valid().len()
                        + if c.invalid().is_empty() {
                            0
                        } else {
                            char::REPLACEMENT_CHARACTER.len_utf8()
                        }
                })
                .sum();
            let mut out = Zeroizing::new(String::with_capacity(needed));
            for chunk in decoded_bytes.utf8_chunks() {
                out.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    out.push(char::REPLACEMENT_CHARACTER);
                }
            }
            out
        }
    }
}

fn parse_basic_auth(header: &str) -> Option<BasicCredentials> {
    let (scheme, rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let b64 = rest.trim_start_matches(' ');
    if b64.is_empty() || b64.bytes().any(|b| b.is_ascii_whitespace() || b < 0x21) {
        return None;
    }
    let mut decoded_bytes = Zeroizing::new(Vec::with_capacity(b64.len()));
    STANDARD.decode_vec(b64, &mut decoded_bytes).ok()?;
    let decoded_str = std::str::from_utf8(&decoded_bytes).ok()?;
    let (raw_id_s, raw_secret_s) = decoded_str.split_once(':')?;
    if raw_id_s.is_empty() || raw_secret_s.is_empty() {
        return None;
    }
    let decoded_id = form_urldecode_component(raw_id_s);
    let decoded_secret = form_urldecode_component(raw_secret_s);
    if decoded_id.is_empty() || decoded_secret.is_empty() {
        return None;
    }
    Some(BasicCredentials {
        raw_id: Zeroizing::new(raw_id_s.to_owned()),
        raw_secret: Zeroizing::new(raw_secret_s.to_owned()),
        decoded_id,
        decoded_secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_decodes_rfc6749_form_encoding_and_rejects_malformed() {
        let hdr = format!(
            "Basic {}",
            STANDARD.encode("my+client%2Bid:sec+ret%2B%2F%3D%26raw&end")
        );
        let creds = parse_basic_auth(&hdr).unwrap();
        assert_eq!(creds.raw_id.as_str(), "my+client%2Bid");
        assert_eq!(creds.decoded_id.as_str(), "my client+id");
        assert_eq!(creds.raw_secret.as_str(), "sec+ret%2B%2F%3D%26raw&end");
        assert_eq!(creds.decoded_secret.as_str(), "sec ret+/=&raw&end");

        let bad_utf8 = format!("Basic {}", STANDARD.encode([0xff, 0xfe, b':', b'a']));
        assert!(parse_basic_auth(&bad_utf8).is_none());

        let lossy = form_urldecode_component("abc%FFdef");
        assert_eq!(lossy.as_str(), "abc\u{FFFD}def");

        for bad in [
            "Bearer abc",
            "Basic ",
            "Basic !!!not-base64!!!",
            &format!("Basic {}", STANDARD.encode("no-colon")),
            &format!("Basic {}", STANDARD.encode(":secret")),
            &format!("Basic {}", STANDARD.encode("id:")),
        ] {
            assert!(parse_basic_auth(bad).is_none(), "should reject {bad:?}");
        }
    }
}
