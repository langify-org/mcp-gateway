//! Category (B) Workspace Architectural Constraint Tests (`docs/design.ja.md` §7(B), `CONTRIBUTING.md`).
//!
//! Mechanically verifies via `cargo metadata --format-version 1 --offline`:
//! 1. Strict 5-crate 3-layer workspace DAG (`gateway-core` at Layer 0; horizontally isolated
//!    `gateway-auth`, `mcp-mux`, `token-vault` at Layer 1; `mcp-gateway` at Layer 2).
//! 2. `gateway-core` has zero internal deps and zero I/O, async, crypto, or HTTP crates.
//! 3. `mcp-mux` (direct normal deps) and `mcp-gateway` (all direct deps) enforce strict
//!    allowlists (matching `gateway-core`) plus transitive blocklists so no unlisted
//!    keyed-crypto, TLS, or outbound HTTP-client crate can sneak in (`MIN-10`).
//! 4. `gateway-auth` has zero HTTP/TLS/HTML crates; `token-vault` has zero HTTP-server/HTML/`reqwest`.
//! 5. ZERO test-forging (or any) Cargo features across all 5 workspace crates.
//! 6. Every workspace crate root declares `#![forbid(unsafe_code)]`.
//! 7. Source-level invariants (`MIN-08` + `MAJ-05`): `state.rs` wires `token_vault::open::<OperatorProof>`
//!    (never `open::<()>`), and zero code in `gateway-core` / `gateway-auth` / `token-vault` uses
//!    `find("://")` for URL scheme parsing.
//! 8. Cross-crate URL differential corpus across `PublicBaseUrl`, `InboundRedirectUri`,
//!    `OutboundUrl`, and `UpstreamCallbackUrl`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value;

const WORKSPACE_CRATES: [&str; 5] = [
    "gateway-core",
    "gateway-auth",
    "mcp-mux",
    "token-vault",
    "mcp-gateway",
];

const LAYER1_CRATES: [&str; 3] = ["gateway-auth", "mcp-mux", "token-vault"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/mcp-gateway -> workspace root")
        .to_path_buf()
}

fn host_target_triple() -> String {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(rustc)
        .arg("-vV")
        .output()
        .expect("failed to execute `rustc -vV`");
    assert!(output.status.success(), "`rustc -vV` failed");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 rustc -vV");
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("host:").map(|s| s.trim().to_owned()))
        .expect("`rustc -vV` must contain `host:` line")
}

fn load_cargo_metadata() -> &'static Value {
    static METADATA: OnceLock<Value> = OnceLock::new();
    METADATA.get_or_init(|| {
        let root = workspace_root();
        let host = host_target_triple();
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .current_dir(&root)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--offline",
                "--filter-platform",
                &host,
                "--manifest-path",
            ])
            .arg(root.join("Cargo.toml"))
            .output()
            .expect("failed to execute `cargo metadata`");
        assert!(
            output.status.success(),
            "`cargo metadata` failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        serde_json::from_slice(&output.stdout).expect("valid cargo metadata JSON")
    })
}

/// Maps package `id` -> `name`, and workspace member `name` -> package JSON object.
struct MetadataGraph {
    id_to_name: BTreeMap<String, String>,
    workspace_pkgs: BTreeMap<String, Value>,
    normal_edges: BTreeMap<String, Vec<String>>,
    all_edges: BTreeMap<String, Vec<String>>,
}

impl MetadataGraph {
    fn from_metadata(meta: &Value) -> Self {
        let member_ids: BTreeSet<String> = meta["workspace_members"]
            .as_array()
            .expect("workspace_members array")
            .iter()
            .map(|v| v.as_str().expect("member id string").to_owned())
            .collect();

        let mut id_to_name = BTreeMap::new();
        let mut workspace_pkgs = BTreeMap::new();
        for pkg in meta["packages"].as_array().expect("packages array") {
            let id = pkg["id"].as_str().expect("pkg id").to_owned();
            let name = pkg["name"].as_str().expect("pkg name").to_owned();
            id_to_name.insert(id.clone(), name.clone());
            if member_ids.contains(&id) {
                workspace_pkgs.insert(name, pkg.clone());
            }
        }

        let mut normal_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut all_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for node in meta["resolve"]["nodes"]
            .as_array()
            .expect("resolve.nodes array")
        {
            let id = node["id"].as_str().expect("node id").to_owned();
            let mut normal = Vec::new();
            let mut all = Vec::new();
            for dep in node["deps"].as_array().expect("node deps array") {
                let dep_id = dep["pkg"].as_str().expect("dep pkg id").to_owned();
                all.push(dep_id.clone());
                let is_normal = dep["dep_kinds"]
                    .as_array()
                    .expect("dep_kinds array")
                    .iter()
                    .any(|dk| dk["kind"].is_null());
                if is_normal {
                    normal.push(dep_id);
                }
            }
            normal_edges.insert(id.clone(), normal);
            all_edges.insert(id, all);
        }

        Self {
            id_to_name,
            workspace_pkgs,
            normal_edges,
            all_edges,
        }
    }

    fn pkg(&self, name: &str) -> &Value {
        self.workspace_pkgs
            .get(name)
            .unwrap_or_else(|| panic!("workspace crate `{name}` missing from metadata"))
    }

    fn pkg_id(&self, name: &str) -> &str {
        self.pkg(name)["id"].as_str().expect("pkg id string")
    }

    /// Collects all transitive dependency crate names reachable via `edges` (excluding `root_name`).
    fn transitive_names(&self, root_name: &str, normal_only: bool) -> BTreeSet<String> {
        let edges = if normal_only {
            &self.normal_edges
        } else {
            &self.all_edges
        };
        let root_id = self.pkg_id(root_name).to_owned();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(root_id.clone());
        queue.push_back(root_id);

        let mut names = BTreeSet::new();
        while let Some(cur) = queue.pop_front() {
            if let Some(nexts) = edges.get(&cur) {
                for nxt in nexts {
                    if visited.insert(nxt.clone()) {
                        if let Some(n) = self.id_to_name.get(nxt) {
                            names.insert(n.clone());
                        }
                        queue.push_back(nxt.clone());
                    }
                }
            }
        }
        names
    }

    /// Collects direct dependencies declared in `Cargo.toml` for `pkg_name`.
    fn direct_dep_names(&self, pkg_name: &str, normal_only: bool) -> BTreeSet<String> {
        self.pkg(pkg_name)["dependencies"]
            .as_array()
            .expect("dependencies array")
            .iter()
            .filter(|d| !normal_only || d["kind"].is_null())
            .map(|d| d["name"].as_str().expect("dep name").to_owned())
            .collect()
    }
}

#[test]
fn workspace_has_exact_five_crates_and_no_legacy_oauth_server() {
    let meta = load_cargo_metadata();
    let graph = MetadataGraph::from_metadata(meta);
    let actual: BTreeSet<&str> = graph.workspace_pkgs.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = WORKSPACE_CRATES.into_iter().collect();
    assert_eq!(
        actual, expected,
        "workspace members must be the exact 5 clean crates"
    );
    assert!(
        !workspace_root().join("crates/oauth-server").exists(),
        "legacy crates/oauth-server directory must be deleted"
    );
}

#[test]
fn gateway_core_has_zero_workspace_io_async_crypto_or_http_deps() {
    let meta = load_cargo_metadata();
    let graph = MetadataGraph::from_metadata(meta);

    let direct_normal = graph.direct_dep_names("gateway-core", true);
    let allowed_direct: BTreeSet<String> = ["serde", "thiserror", "url"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(
        direct_normal.is_subset(&allowed_direct),
        "gateway-core direct normal deps must be subset of {allowed_direct:?}, got: {direct_normal:?}"
    );

    let trans_normal = graph.transitive_names("gateway-core", true);
    for ws in WORKSPACE_CRATES {
        assert!(
            !trans_normal.contains(ws),
            "gateway-core must have zero internal workspace deps, found `{ws}`"
        );
    }

    let forbidden = [
        "tokio",
        "hyper",
        "hyper-util",
        "axum",
        "rustls",
        "hyper-rustls",
        "tokio-rustls",
        "sha2",
        "chacha20poly1305",
        "ring",
        "aws-lc-rs",
        "aws-lc-sys",
        "subtle",
        "getrandom",
        "reqwest",
        "hmac",
        "hkdf",
        "aes",
        "aead",
        "zeroize",
        "maud",
    ];
    for bad in forbidden {
        assert!(
            !trans_normal.contains(bad),
            "gateway-core must not depend on `{bad}` (normal transitive deps: {trans_normal:?})"
        );
    }
}

#[test]
fn layer1_crates_have_zero_horizontal_or_upward_workspace_deps() {
    let meta = load_cargo_metadata();
    let graph = MetadataGraph::from_metadata(meta);

    for &layer1 in &LAYER1_CRATES {
        // Check BOTH normal and dev/build dependencies so horizontal coupling cannot creep in via tests.
        let all_deps = graph.transitive_names(layer1, false);
        for ws in WORKSPACE_CRATES {
            if ws == "gateway-core" || ws == layer1 {
                continue;
            }
            assert!(
                !all_deps.contains(ws),
                "Layer 1 crate `{layer1}` must NOT depend on workspace crate `{ws}`"
            );
        }
        let direct_normal = graph.direct_dep_names(layer1, true);
        assert!(
            direct_normal.contains("gateway-core"),
            "Layer 1 crate `{layer1}` must build on Layer 0 `gateway-core`"
        );
    }
}

#[test]
fn mcp_mux_and_mcp_gateway_enforce_strict_dependency_allowlists() {
    let meta = load_cargo_metadata();
    let graph = MetadataGraph::from_metadata(meta);

    // MIN-10: Strict direct normal dependency allowlist for `mcp-mux` (matching `gateway-core`).
    let mux_direct_normal = graph.direct_dep_names("mcp-mux", true);
    let allowed_mux_direct: BTreeSet<String> = [
        "base64",
        "bytes",
        "gateway-core",
        "http",
        "http-body",
        "http-body-util",
        "serde",
        "serde_json",
        "thiserror",
        "tokio",
        "tracing",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(
        mux_direct_normal.is_subset(&allowed_mux_direct),
        "mcp-mux direct normal deps must be subset of strict allowlist {allowed_mux_direct:?}, got: {mux_direct_normal:?}"
    );

    // Defense-in-depth: inspect ALL transitive normal deps of `mcp-mux`.
    let mux_normal = graph.transitive_names("mcp-mux", true);
    let forbidden_for_mux = [
        "chacha20poly1305",
        "ring",
        "aws-lc-rs",
        "aws-lc-sys",
        "subtle",
        "rustls",
        "hyper-rustls",
        "tokio-rustls",
        "webpki-roots",
        "rustls-platform-verifier",
        "openssl",
        "native-tls",
        "hyper-tls",
        "reqwest",
        "ureq",
        "hmac",
        "hkdf",
        "aes",
        "aead",
        "ed25519-dalek",
        "p256",
        "rsa",
        "blake3",
        "axum",
        "hyper",
        "hyper-util",
        "maud",
    ];
    for bad in forbidden_for_mux {
        assert!(
            !mux_normal.contains(bad),
            "mcp-mux normal deps must not include `{bad}`"
        );
    }

    // gateway-auth: zero HTTP server/client/TLS/HTML crates.
    let auth_normal = graph.transitive_names("gateway-auth", true);
    for bad in [
        "axum",
        "hyper",
        "hyper-util",
        "rustls",
        "hyper-rustls",
        "tokio-rustls",
        "openssl",
        "native-tls",
        "reqwest",
        "ureq",
        "maud",
    ] {
        assert!(
            !auth_normal.contains(bad),
            "gateway-auth normal deps must not include `{bad}`"
        );
    }

    // token-vault: zero HTTP server, HTML, or reqwest crates.
    let vault_normal = graph.transitive_names("token-vault", true);
    for bad in ["axum", "maud", "reqwest", "ureq"] {
        assert!(
            !vault_normal.contains(bad),
            "token-vault normal deps must not include `{bad}`"
        );
    }

    // MIN-10: Strict direct dependency allowlist for `mcp-gateway` (normal AND dev/build deps).
    let gw_direct_normal = graph.direct_dep_names("mcp-gateway", true);
    let allowed_gw_direct_normal: BTreeSet<String> = [
        "axum",
        "bytes",
        "clap",
        "gateway-auth",
        "gateway-core",
        "http",
        "http-body",
        "http-body-util",
        "hyper",
        "hyper-util",
        "maud",
        "mcp-mux",
        "serde",
        "serde_json",
        "thiserror",
        "token-vault",
        "tokio",
        "toml",
        "tracing",
        "tracing-subscriber",
        "url",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(
        gw_direct_normal.is_subset(&allowed_gw_direct_normal),
        "mcp-gateway direct normal deps must be subset of strict allowlist {allowed_gw_direct_normal:?}, got: {gw_direct_normal:?}"
    );

    let gw_direct_all = graph.direct_dep_names("mcp-gateway", false);
    let mut allowed_gw_direct_all = allowed_gw_direct_normal;
    allowed_gw_direct_all.insert("tempfile".to_owned());
    assert!(
        gw_direct_all.is_subset(&allowed_gw_direct_all),
        "mcp-gateway direct deps (all kinds) must be subset of strict allowlist {allowed_gw_direct_all:?}, got: {gw_direct_all:?}"
    );
}

#[test]
fn zero_test_forging_cargo_features_across_all_workspace_crates() {
    let meta = load_cargo_metadata();
    let graph = MetadataGraph::from_metadata(meta);

    for ws in WORKSPACE_CRATES {
        let features = graph.pkg(ws)["features"]
            .as_object()
            .expect("features object");
        assert!(
            features.is_empty(),
            "workspace crate `{ws}` must expose zero Cargo features (prevents test-forging features), got: {features:?}"
        );
    }
}

#[test]
fn every_workspace_crate_root_forbids_unsafe_code() {
    let root = workspace_root();
    let crate_roots = [
        "crates/gateway-core/src/lib.rs",
        "crates/gateway-auth/src/lib.rs",
        "crates/mcp-mux/src/lib.rs",
        "crates/token-vault/src/lib.rs",
        "crates/mcp-gateway/src/lib.rs",
        "crates/mcp-gateway/src/main.rs",
    ];
    for rel in crate_roots {
        let content = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let first_line = content.lines().next().unwrap_or("");
        assert_eq!(
            first_line.trim(),
            "#![forbid(unsafe_code)]",
            "{rel} must begin with `#![forbid(unsafe_code)]`"
        );
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
    {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn state_wires_operator_proof_and_url_parsers_forbid_scheme_substring_find() {
    let root = workspace_root();

    // MIN-08: Verify Layer 2 wires `token_vault::open::<OperatorProof>` (never `open::<()>`).
    let state_path = root.join("crates/mcp-gateway/src/state.rs");
    let state_src = std::fs::read_to_string(&state_path).expect("read state.rs");
    assert!(
        state_src.contains("token_vault::open::<OperatorProof>("),
        "crates/mcp-gateway/src/state.rs must call `token_vault::open::<OperatorProof>(`"
    );

    let mut gw_src_files = Vec::new();
    collect_rs_files(&root.join("crates/mcp-gateway/src"), &mut gw_src_files);
    for file in gw_src_files {
        let src = std::fs::read_to_string(&file).expect("read mcp-gateway src file");
        for (idx, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !code.contains("open::<()>") && !code.contains("open::< () >"),
                "{}:{} must never instantiate `token_vault::open::<()>`",
                file.display(),
                idx + 1
            );
        }
    }

    // MAJ-05: Zero `find("://")` in code across gateway-core, gateway-auth, and token-vault.
    for crate_src in [
        "crates/gateway-core/src",
        "crates/gateway-auth/src",
        "crates/token-vault/src",
    ] {
        let mut files = Vec::new();
        collect_rs_files(&root.join(crate_src), &mut files);
        assert!(!files.is_empty(), "expected .rs files under {crate_src}");
        for file in files {
            let src = std::fs::read_to_string(&file).expect("read crate src file");
            for (idx, line) in src.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                assert!(
                    !code.contains(r#"find("://")"#),
                    "{}:{} must not use `find(\"://\")` (use gateway_core::parse_http_url)",
                    file.display(),
                    idx + 1
                );
            }
        }
    }
}

#[test]
fn cross_crate_url_differential_corpus_agrees_on_adversarial_inputs() {
    use gateway_auth::InboundRedirectUri;
    use gateway_core::PublicBaseUrl;
    use token_vault::{OutboundUrl, UpstreamCallbackUrl};

    // Corpus 1: Universally rejected adversarial URLs across ALL 4 URL value types.
    let universally_rejected = [
        "https:evil.com/a://b",
        "foo:https://example.com/cb",
        "http://127.1/cb",
        "http://0177.0.0.1/cb",
        "http://2130706433/cb",
        "http://127.0.0.2/cb",
        "http://localhost./cb",
        "https://localhost./cb",
        "http://[::1]/a%5Cb",
        "http://[::1]/a%5cb",
        "http://[::1]/a\\b",
        "https://ex.com/%%32e%%32e",
        "https://ex.com/%2e%2e/admin",
        "https://ex.com/a/..;/b",
        "https://ex.com/a//b",
        "https://ex.com/a%2Fb",
        "https://ex.com/a%00b",
        "https://user@ex.com/cb",
        "https://user:pass@ex.com/cb",
        "https://ex.com:0/cb",
        "https://ex.com/cb#frag",
        "http://example.com/cb",
        "javascript://example.com/%0aalert(1)",
        " https://example.com/cb",
        "https://example.com/cb\n",
        "https://example.com/cb?code=1",
    ];
    for raw in universally_rejected {
        assert!(
            PublicBaseUrl::parse(raw).is_err(),
            "PublicBaseUrl must reject adversarial URL {raw:?}"
        );
        assert!(
            InboundRedirectUri::parse(raw).is_err(),
            "InboundRedirectUri must reject adversarial URL {raw:?}"
        );
        assert!(
            OutboundUrl::parse(raw).is_err(),
            "OutboundUrl must reject adversarial URL {raw:?}"
        );
        assert!(
            UpstreamCallbackUrl::parse(raw).is_err(),
            "UpstreamCallbackUrl must reject adversarial URL {raw:?}"
        );
    }

    // Corpus 2: Canonical IPv6 loopback & percent-encoding normalization must agree identically.
    let canonical_pairs = [
        ("http://[0:0:0:0:0:0:0:1]/cb", "http://[::1]/cb"),
        ("http://[0::1]:8080/cb", "http://[::1]:8080/cb"),
        ("HTTPS://EXAMPLE.COM:443/a/%7eb", "https://example.com/a/~b"),
        (
            "https://example.com/a/%c3%a9",
            "https://example.com/a/%C3%A9",
        ),
    ];
    for (raw, expected) in canonical_pairs {
        assert_eq!(
            PublicBaseUrl::parse(raw).expect("PublicBaseUrl").as_str(),
            expected,
            "PublicBaseUrl canonicalization for {raw:?}"
        );
        assert_eq!(
            InboundRedirectUri::parse(raw)
                .expect("InboundRedirectUri")
                .as_str(),
            expected,
            "InboundRedirectUri canonicalization for {raw:?}"
        );
        assert_eq!(
            OutboundUrl::parse(raw).expect("OutboundUrl").as_str(),
            expected,
            "OutboundUrl canonicalization for {raw:?}"
        );
        assert_eq!(
            UpstreamCallbackUrl::parse(raw)
                .expect("UpstreamCallbackUrl")
                .as_str(),
            expected,
            "UpstreamCallbackUrl canonicalization for {raw:?}"
        );
    }

    // Corpus 3: Explicit policy boundaries across the 4 URL types.
    // `http://localhost:8080/cb`: allowed ONLY for RFC 8252 redirect/callback URLs.
    let http_localhost = "http://localhost:8080/cb";
    assert!(PublicBaseUrl::parse(http_localhost).is_err());
    assert!(OutboundUrl::parse(http_localhost).is_err());
    assert_eq!(
        InboundRedirectUri::parse(http_localhost).unwrap().as_str(),
        http_localhost
    );
    assert_eq!(
        UpstreamCallbackUrl::parse(http_localhost).unwrap().as_str(),
        http_localhost
    );

    // `https://example.com/cb?foo=bar`: allowed ONLY for InboundRedirectUri (non-reserved query).
    let with_query = "https://example.com/cb?foo=bar";
    assert!(PublicBaseUrl::parse(with_query).is_err());
    assert!(OutboundUrl::parse(with_query).is_err());
    assert!(UpstreamCallbackUrl::parse(with_query).is_err());
    assert_eq!(
        InboundRedirectUri::parse(with_query).unwrap().as_str(),
        with_query
    );
}
