use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::code::{AuthCodeRecord, CodeTakeError};
use crate::refined::{CanonicalResource, ClientId};
use crate::time::unix_now;
use crate::token::{self, AccessTokenKind, RefreshTokenKind};

use super::types::{TokenError, TokenRequest, TokenResponse};
use super::{AuthServer, RegisteredClient};

impl AuthServer {
    fn take_code(&self, code: &str, now_unix: u64) -> Result<AuthCodeRecord, CodeTakeError> {
        self.codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(code, now_unix)
    }

    /// Executes OAuth 2.1 `POST /token` (`authorization_code` and `refresh_token` grants)
    /// with dual client auth (`client_secret_basic` / `client_secret_post`), unconditional
    /// single-use code consumption, PKCE `S256` verification, and RFC 8707 audience binding
    /// (Theorems O4, O5, O6, O7, O11).
    pub fn exchange_token(&self, req: TokenRequest) -> Result<TokenResponse, TokenError> {
        self.exchange_token_at(req, unix_now())
    }

    pub(crate) fn exchange_token_at(
        &self,
        req: TokenRequest,
        now_unix: u64,
    ) -> Result<TokenResponse, TokenError> {
        // Theorem O7: Unconditionally burn any presented authorization code on EVERY
        // authorization_code attempt before any check can fail, making replay or brute-force
        // impossible even on invalid_client / PKCE / redirect_uri / resource failures.
        let consumed_code = if req.grant_type.as_deref() == Some("authorization_code") {
            req.code
                .as_deref()
                .filter(|c| !c.is_empty())
                .map(|c| self.take_code(c, now_unix))
        } else {
            None
        };

        let client = self.authenticate_token_client(&req)?;

        match req.grant_type.as_deref() {
            Some("authorization_code") => {
                self.exchange_authorization_code(client, &req, consumed_code, now_unix)
            }
            Some("refresh_token") => self.exchange_refresh_token(client, &req, now_unix),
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

                // If body also contains client_id, it must match Basic client_id.
                if let Some(body_cid) = req.client_id.as_deref()
                    && body_cid != creds.decoded_id.as_str()
                    && body_cid != creds.raw_id.as_str()
                {
                    return Err(TokenError::InvalidRequest {
                        description: "client_id in body does not match Basic auth client_id",
                    });
                }

                // Prefer RFC 6749 §2.3.1 form-decoded pair; allow raw Basic pair fallback if
                // encoding differs (e.g. standard base64 secret sent via curl -u).
                let client = self
                    .clients_by_id
                    .get(creds.decoded_id.as_str())
                    .or_else(|| self.clients_by_id.get(creds.raw_id.as_str()));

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
                        let _ = self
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
                let client = self.clients_by_id.get(cid);
                let verified = match client {
                    Some(c) => c.secret_verifier.verify(secret.as_bytes()),
                    None => {
                        let _ = self.dummy_client_verifier.verify(secret.as_bytes());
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
        now_unix: u64,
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
            .endpoints
            .get(&record.endpoint)
            .filter(|ep| {
                ep.resource == record.resource && ep.allowed_clients.contains(&client.name)
            })
            .ok_or(TokenError::InvalidTarget {
                description: "client is no longer authorized for this resource",
            })?;

        Ok(self.mint_token_pair(&client.client_id, &ep.resource, now_unix))
    }

    fn exchange_refresh_token(
        &self,
        client: &RegisteredClient,
        req: &TokenRequest,
        now_unix: u64,
    ) -> Result<TokenResponse, TokenError> {
        let raw_rt = req
            .refresh_token
            .as_deref()
            .ok_or(TokenError::InvalidRequest {
                description: "missing refresh_token",
            })?;

        let rt = token::verify::<RefreshTokenKind>(
            &self.signing_key,
            raw_rt,
            now_unix,
            self.refresh_token_ttl_secs,
        )
        .map_err(|_| TokenError::InvalidGrant {
            description: "invalid or expired refresh_token",
        })?;

        if rt.cid != client.client_id {
            return Err(TokenError::InvalidGrant {
                description: "refresh_token was issued to another client",
            });
        }

        if let Some(raw_res) = req.resource.as_deref() {
            let requested =
                CanonicalResource::parse(raw_res).map_err(|_| TokenError::InvalidTarget {
                    description: "invalid RFC 8707 resource parameter",
                })?;
            if requested != rt.aud {
                return Err(TokenError::InvalidTarget {
                    description: "resource does not match refresh_token audience",
                });
            }
        }

        let ep = self
            .endpoints
            .values()
            .find(|ep| ep.resource == rt.aud)
            .filter(|ep| ep.allowed_clients.contains(&client.name))
            .ok_or(TokenError::InvalidGrant {
                description: "client is no longer authorized for this endpoint",
            })?;

        Ok(self.mint_token_pair(&client.client_id, &ep.resource, now_unix))
    }

    fn mint_token_pair(
        &self,
        cid: &ClientId,
        aud: &CanonicalResource,
        now_unix: u64,
    ) -> TokenResponse {
        let access_token = token::mint::<AccessTokenKind>(
            &self.signing_key,
            cid,
            aud,
            now_unix,
            self.access_token_ttl_secs,
        );
        let refresh_token = token::mint::<RefreshTokenKind>(
            &self.signing_key,
            cid,
            aud,
            now_unix,
            self.refresh_token_ttl_secs,
        );
        TokenResponse::new(access_token, self.access_token_ttl_secs, refresh_token)
    }
}

struct BasicCredentials {
    raw_id: Zeroizing<String>,
    raw_secret: Zeroizing<String>,
    decoded_id: Zeroizing<String>,
    decoded_secret: Zeroizing<String>,
}

/// Decodes a single RFC 6749 §2.3.1 `application/x-www-form-urlencoded` credential component
/// (`+` -> `' '`, then `%XX` percent-decoding) strictly inside pre-sized `Zeroizing` buffers so
/// plaintext `client_secret` is never copied into unzeroized temporary allocations.
fn form_urldecode_component(raw: &str) -> Zeroizing<String> {
    let mut plus_replaced = Zeroizing::new(Vec::with_capacity(raw.len()));
    for &b in raw.as_bytes() {
        plus_replaced.push(if b == b'+' { b' ' } else { b });
    }
    let mut decoded_bytes = Zeroizing::new(Vec::with_capacity(plus_replaced.len()));
    decoded_bytes.extend(percent_encoding::percent_decode(&plus_replaced));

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
    // Decode in-place into a pre-sized Zeroizing<Vec<u8>> (decoded length <= b64.len()),
    // avoiding reallocations and ensuring zeroization even on decode or UTF-8 failure.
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
    fn basic_auth_decodes_rfc6749_form_encoding_and_rejects_invalid_inputs() {
        // '+' decodes to ' ', while '%2B' decodes to literal '+', '%26' to '&', and raw '&' is preserved
        let hdr = format!(
            "Basic {}",
            STANDARD.encode("my+client%2Bid:sec+ret%2B%2F%3D%26raw&end")
        );
        let creds = parse_basic_auth(&hdr).unwrap();
        assert_eq!(creds.raw_id.as_str(), "my+client%2Bid");
        assert_eq!(creds.decoded_id.as_str(), "my client+id");
        assert_eq!(creds.raw_secret.as_str(), "sec+ret%2B%2F%3D%26raw&end");
        assert_eq!(creds.decoded_secret.as_str(), "sec ret+/=&raw&end");

        // Invalid UTF-8 after base64 decode cleanly returns None (zeroizing decoded_bytes on drop)
        let bad_utf8 = format!("Basic {}", STANDARD.encode([0xff, 0xfe, b':', b'a']));
        assert!(parse_basic_auth(&bad_utf8).is_none());

        // Non-UTF-8 percent-encoded bytes fall back lossily without panicking
        let lossy = form_urldecode_component("abc%FFdef");
        assert_eq!(lossy.as_str(), "abc\u{FFFD}def");

        // Missing colon, empty id, empty secret, wrong scheme, bad base64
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
