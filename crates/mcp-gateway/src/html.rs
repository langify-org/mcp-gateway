//! Shared zero-JS Maud HTML shell and inline stylesheet used by both the private operator
//! admin UI (`ui_listen`) and the public TV-Login authorization poll screen (`mcp_listen`).

use axum::http::StatusCode;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use maud::{DOCTYPE, Markup, PreEscaped, html};

/// Inline CSS shared by all zero-JS HTML views (light & dark mode, zero external assets).
pub const STYLE: &str = "\
:root{color-scheme:light dark;--bg:#f8fafc;--card:#fff;--fg:#0f172a;--muted:#64748b;--bd:#e2e8f0;--accent:#2563eb;--ok:#15803d;--ok-bg:#dcfce7;--warn:#a16207;--warn-bg:#fef9c3;--err:#b91c1c;--err-bg:#fee2e2}\
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--card:#111827;--fg:#f1f5f9;--muted:#94a3b8;--bd:#1f2937;--accent:#3b82f6;--ok:#86efac;--ok-bg:#14532d;--warn:#fde047;--warn-bg:#422006;--err:#fca5a5;--err-bg:#7f1d1d}}\
*{box-sizing:border-box}body{margin:0;padding:1.25rem;font:15px/1.5 system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}\
main{max-width:56rem;margin:0 auto}header{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1rem;flex-wrap:wrap}\
h1{font-size:1.35rem;margin:0}h2{font-size:1.1rem;margin:0 0 .75rem}.card{background:var(--card);border:1px solid var(--bd);border-radius:.6rem;padding:1rem;margin-bottom:.9rem}\
.row{display:flex;justify-content:space-between;align-items:center;gap:.75rem;flex-wrap:wrap}.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:.4rem 1rem;margin:.65rem 0;font-size:.9rem}\
.k{color:var(--muted);font-size:.8rem;display:block}.badge{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--bd)}\
.b-ok{background:var(--ok-bg);color:var(--ok);border-color:transparent}.b-warn{background:var(--warn-bg);color:var(--warn);border-color:transparent}.b-err{background:var(--err-bg);color:var(--err);border-color:transparent}\
.banner{padding:.7rem .9rem;border-radius:.5rem;margin-bottom:1rem;font-size:.92rem}.banner.ok{background:var(--ok-bg);color:var(--ok)}.banner.warn{background:var(--warn-bg);color:var(--warn)}.banner.err{background:var(--err-bg);color:var(--err)}\
.actions{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.65rem}.actions form{margin:0}button,.btn{display:inline-block;padding:.45rem .85rem;border-radius:.4rem;border:1px solid var(--bd);background:var(--card);color:var(--fg);font:inherit;cursor:pointer;text-decoration:none}\
button.primary,.btn.primary{background:var(--accent);color:#fff;border-color:var(--accent)}button.danger{color:var(--err);border-color:var(--err)}\
input[type=password],input[type=text],select{width:100%;padding:.55rem .7rem;border:1px solid var(--bd);border-radius:.4rem;background:var(--bg);color:var(--fg);font:inherit;margin:.4rem 0 .75rem}\
.code-box{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:1.75rem;font-weight:700;letter-spacing:.12em;text-align:center;padding:1rem;margin:.75rem 0;border:2px dashed var(--accent);border-radius:.5rem;background:var(--bg)}\
.muted{color:var(--muted);font-size:.88rem}\
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.86rem;word-break:break-all}dl{margin:.5rem 0}dt{color:var(--muted);font-size:.8rem;margin-top:.5rem}dd{margin:.1rem 0 0}";

pub fn page(title: &str, body: Markup) -> Markup {
    page_with_refresh(title, None, body)
}

pub fn page_with_refresh(title: &str, refresh: Option<(u64, &str)>, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                @if let Some((secs, url)) = refresh {
                    meta http-equiv="refresh" content=(format!("{secs};url={url}"));
                }
                title { (title) }
                style { (PreEscaped(STYLE)) }
            }
            body {
                main { (body) }
            }
        }
    }
}

pub fn html_resp(status: StatusCode, markup: Markup) -> Response {
    let ct = [(header::CONTENT_TYPE, "text/html; charset=utf-8")];
    (status, ct, markup.into_string()).into_response()
}
