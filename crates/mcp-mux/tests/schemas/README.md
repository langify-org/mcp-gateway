# Vendored Official MCP `2026-07-28` JSON Schema

This directory vendors the official Model Context Protocol `2026-07-28` core JSON Schema for 100% offline mechanical conformance testing in `crates/mcp-mux/tests/schema_conformance.rs`.

## Provenance

- **File**: `mcp-2026-07-28.schema.json`
- **Upstream Raw URL**: `https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/schema/2026-07-28/schema.json`
- **JSON Schema Draft**: `https://json-schema.org/draft/2020-12/schema`
- **SHA-256 Digest**: `2e3a8972df2154523045cd33e388f8856b3505cbcd7d38d048f3cd3cf6c5d937`
- **Git Blob SHA-1 (ETag / content object ID)**: `347f549a42ae859bd2c2d86f625a892a96e86012`
- **Exact Byte Length**: `182025` bytes
- **`$defs` Count**: `155`
- **Vendored Into This Repository At Commit**: `d037796aa07088cd3eec27a695fd2b3e5f5893a9` (`2026-12-06`)

## Offline Integrity Verification

`tests/schema_conformance.rs::vendored_schema_provenance_sha256_and_metadata` asserts the exact SHA-256 digest, byte length, `$schema` URI, and `$defs` count on every `cargo test -p mcp-mux` run.

To verify manually:

```sh
sha256sum crates/mcp-mux/tests/schemas/mcp-2026-07-28.schema.json
git hash-object crates/mcp-mux/tests/schemas/mcp-2026-07-28.schema.json
```
