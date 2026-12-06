//! Zero-JS Maud HTML templates for the operator Web UI (`server.ui_listen`).

use maud::{Markup, html};
use token_vault::{CredentialId, CredentialStateKind, CredentialStatus, EndpointsSummary};

use crate::html::page;

use super::{Notice, UiState};

pub(super) fn render_error_page(state: &UiState, msg: &str) -> Markup {
    page(
        &state.cfg().title,
        html! {
            div class="card" {
                h2 { "Action Failed" }
                p class="banner err" { (msg) }
                p { a class="btn" href=(state.path("/")) { "Back to Dashboard" } }
            }
        },
    )
}

pub(super) fn render_login(state: &UiState, error: Option<&str>) -> Markup {
    let title = &state.cfg().title;
    page(
        title,
        html! {
            header { h1 { (title) } }
            div class="card" {
                h2 { "Operator Login" }
                @if let Some(err) = error { p class="banner err" { (err) } }
                form method="post" action=(state.path("/login")) {
                    label for="token" { "Operator Token" }
                    input id="token" name="token" type="password" autocomplete="current-password" required autofocus;
                    button class="primary" type="submit" { "Sign In" }
                }
            }
        },
    )
}

pub(super) fn render_dashboard(
    state: &UiState,
    creds: &[CredentialStatus],
    notice: Option<Notice>,
) -> Markup {
    let cfg = state.cfg();
    page(
        &cfg.title,
        html! {
            header {
                h1 { (&cfg.title) }
                @if !cfg.is_unauthenticated {
                    form method="post" action=(state.path("/logout")) {
                        button type="submit" { "Logout" }
                    }
                }
            }
            @if cfg.is_unauthenticated {
                div class="banner warn" {
                    strong { "Warning: " }
                    "Unauthenticated UI mode is enabled (loopback only). Anyone with local access can manage OAuth credentials."
                }
            }
            @if let Some((class, msg)) = notice.map(Notice::banner) {
                div class=(class) { (msg) }
            }
            @for cred in creds { (render_credential_card(state, cred)) }
        },
    )
}

fn render_credential_card(state: &UiState, cred: &CredentialStatus) -> Markup {
    let (badge_cls, badge_lbl) = match cred.state {
        CredentialStateKind::Active => ("badge b-ok", "Active"),
        CredentialStateKind::NeedsLogin => ("badge b-warn", "Needs Login"),
        CredentialStateKind::Refreshing => ("badge b-warn", "Refreshing"),
        CredentialStateKind::Backoff => ("badge b-err", "Backoff"),
        CredentialStateKind::Static => ("badge", "Static"),
    };
    let is_oauth = cred.state != CredentialStateKind::Static;
    let start_lbl = if matches!(cred.state, CredentialStateKind::NeedsLogin) {
        "Login"
    } else {
        "Re-login"
    };
    html! {
        section class="card" {
            div class="row" {
                div {
                    strong { (cred.id.as_str()) } " " span class="badge" { (cred.kind) }
                    @if cred.manual_paste { " " span class="badge" { "Manual Paste" } }
                }
                span class=(badge_cls) { (badge_lbl) }
            }
            div class="meta" {
                div {
                    span class="k" { "Routes" }
                    @if cred.routes.is_empty() { "—" } @else {
                        @for (i, r) in cred.routes.iter().enumerate() {
                            @if i > 0 { ", " }
                            code { (r) }
                        }
                    }
                }
                @if is_oauth {
                    div {
                        span class="k" { "Expires (UTC)" }
                        @if let Some(e) = &cred.expires_at { code { (e) } } @else { "—" }
                    }
                    div {
                        span class="k" { "Refresh Token" }
                        @if cred.has_refresh_token { "Present" } @else { "None" }
                    }
                    @if cred.kind == "oauth_dcr" {
                        div {
                            span class="k" { "DCR Client" }
                            @if cred.has_dcr_registration { "Registered" } @else { "Not registered" }
                        }
                    }
                }
            }
            @if cred.backoff_active {
                p class="banner warn" { "Refresh backoff active — retrying automatically after cooldown." }
            }
            @if let Some(err) = &cred.last_error {
                p class="banner err" { "Last error: " (err) }
            }
            @if is_oauth {
                div class="actions" {
                    form method="post" action=(state.path(&format!("/auth/start/{}", cred.id))) {
                        button class="primary" type="submit" { (start_lbl) }
                    }
                    form method="post" action=(state.path(&format!("/auth/revoke/{}", cred.id))) {
                        button class="danger" type="submit" { "Revoke" }
                    }
                }
            }
        }
    }
}

pub(super) fn render_confirm(
    state: &UiState,
    cred_id: &CredentialId,
    ep: &EndpointsSummary,
    changed: bool,
    fingerprint_hex: &str,
) -> Markup {
    page(
        &state.cfg().title,
        html! {
            header { h1 { "Confirm Discovered Endpoints" } }
            div class="card" {
                h2 { "Credential: " code { (cred_id.as_str()) } }
                @if changed {
                    p class="banner err" {
                        strong { "Warning: " }
                        "Discovered OAuth endpoints have CHANGED since they were previously pinned. Verify every URL carefully before continuing."
                    }
                } @else {
                    p class="banner warn" {
                        "First-time endpoint discovery. Verify the endpoints below before authorizing; once confirmed they will be pinned in the vault."
                    }
                }
                dl {
                    @if let Some(iss) = &ep.issuer { dt { "Issuer" } dd { code { (iss) } } }
                    dt { "Authorization Endpoint" } dd { code { (&ep.authorization_endpoint) } }
                    dt { "Token Endpoint" } dd { code { (&ep.token_endpoint) } }
                    @if let Some(reg) = &ep.registration_endpoint {
                        dt { "Registration Endpoint (DCR)" } dd { code { (reg) } }
                    }
                    @if let Some(rev) = &ep.revocation_endpoint {
                        dt { "Revocation Endpoint" } dd { code { (rev) } }
                    }
                }
                div class="actions" {
                    form method="post" action=(state.path(&format!("/auth/start/{cred_id}"))) {
                        input type="hidden" name="confirm_fingerprint" value=(fingerprint_hex);
                        button class="primary" type="submit" { "Confirm & Continue" }
                    }
                    a class="btn" href=(state.path("/")) { "Cancel" }
                }
            }
        },
    )
}

pub(super) fn render_manual_paste(
    state: &UiState,
    cred_id: &CredentialId,
    authorize_link: Option<(&str, &str)>,
    error_msg: Option<&str>,
) -> Markup {
    page(
        &state.cfg().title,
        html! {
            header { h1 { "Manual Callback Authorization" } }
            div class="card" {
                h2 { "Credential: " code { (cred_id.as_str()) } }
                @if let Some(err) = error_msg {
                    p class="banner err" { (err) }
                    p { "If you pasted the wrong URL, paste the correct redirected URL below, or cancel to start a new login from the dashboard:" }
                }
                @if let Some((auth_url, redirect_uri)) = authorize_link {
                    p {
                        "1. Open the authorization link below in a new tab and approve access. Your browser will redirect to "
                        code { (redirect_uri) }
                        " (an unreachable page error is expected)."
                    }
                    p {
                        a class="btn primary" href=(auth_url) target="_blank" rel="noopener noreferrer" {
                            "Open Authorization Page"
                        }
                    }
                    p { "2. Copy the complete redirected URL from your browser address bar and paste it below:" }
                }
                form method="post" action=(state.path(&format!("/auth/paste/{cred_id}"))) {
                    label for="callback_url" { "Redirected Callback URL" }
                    input id="callback_url" name="callback_url" type="text" required autocomplete="off" placeholder="http://localhost:.../callback?code=...&state=...";
                    div class="actions" {
                        button class="primary" type="submit" { "Complete Login" }
                        a class="btn" href=(state.path("/")) { "Cancel" }
                    }
                }
            }
        },
    )
}
