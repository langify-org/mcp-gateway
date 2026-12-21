import Lake.Toml
import Gateway.Auth.Login
import Gateway.Vault.Spec

namespace Gateway
open Lean Transport

structure Endpoint where
  resource : Auth.Resource
  path : String
  upstreams : List UpstreamId
  legacy : Bool
  maxItems : Nat
  maxBytes : Nat
  subscriptions : Nat
  perCaller : Nat

structure Config where
  mcp : Base
  ui : Base
  title : String
  mcpAddr : Std.Net.SocketAddress
  uiAddr : Std.Net.SocketAddress
  maxBody : Nat
  headerTimeout : Nat
  writeTimeout : Nat
  shutdown : Nat
  maxMcp : Nat
  maxUi : Nat
  maxRpc : Nat
  maxStreams : Nat
  margin : Nat
  flowTtl : Nat
  origins : List String
  lifetime : Auth.Lifetime
  dir : String
  vaultKey : String
  signing : String
  previous : Option String
  operatorFile : String
  credentials : List (CredentialId × Vault.Credential)
  upstreams : List Vault.Upstream
  clients : List (Auth.Client String)
  endpoints : List Endpoint

namespace Config
abbrev Check := Except String
private def expectValue (v : Option α) (msg : String) : Check α := match v with
  | some a => .ok a
  | none => .error msg

private partial def convert : Lake.Toml.Value → Check Json
  | .string _ s => pure (.str s)
  | .integer _ n => pure (toJson n)
  | .boolean _ b => pure (.bool b)
  | .array _ a => return .arr (← a.mapM convert)
  | .table' _ t => do
    let pairs ← t.foldM (fun acc k v => return (k.getString!, ← convert v) :: acc) []
    return obj pairs
  | _ => throw "unexpected TOML value"

private def require (b : Bool) (msg : String) : Check Unit := unless b do throw msg

private def only (j : Json) (allowed : String) : Check Unit := do
  require j.getObj?.isOk "expected table"
  for (k,_) in entries j do
    require ((allowed.splitOn " ").contains k) s!"unknown or unsupported key '{k}'"

private def parse [FromJson α] (j : Json) (k : String) (fallback : Option α := none) : Check α :=
  match j.getObjVal? k, fallback with
  | .error _, some x => pure x
  | .ok v, _ => (fromJson? v).mapError fun _ => s!"invalid {k}"
  | _, _ => throw s!"missing {k}"

private def table (j : Json) (k : String) : Check Json := do
  let v ← parse j k (some (obj []))
  require v.getObj?.isOk s!"invalid table {k}"
  return v

private def num (j : Json) (k : String) (d : Nat) (minVal := 1) : Check Nat := do
  let n ← parse j k (some d)
  require (minVal ≤ n && n ≤ 4294967295) s!"out of range {k}"
  return n

private def idOf (kind : IdKind) (s : String) : Check (Gateway.Id kind) :=
  expectValue (Gateway.Id.parse kind s) s!"invalid identifier '{s}'"

private def path (p : String) : Check String := do
  let tail := if p.startsWith "/" then (p.drop 1).toString else p
  require (!p.startsWith "/nix/store/" && !p.contains '\x00' && !tail.isEmpty &&
    (tail.splitOn "/").all (fun x => x != "." && x != ".." && !x.isEmpty)) "unsafe secret path"
  return p

private def file (j : Json) (k : String) : Check String := do path (← parse j k)
private def optionalFile (j : Json) (k : String) : Check (Option String) := do
  if (get j k).isNull then return none
  return some (← file j k)

private def base (j : Json) := expectValue (Base.parse (str j "public_base_url")) "invalid public_base_url"

private def listen (s : String) : Check Std.Net.SocketAddress := do
  let some (host,port) := if s.startsWith "[" then split (s.drop 1).toString "]:" else split s ":"
    | throw "expected IP:port"
  let some p := port.toNat? | throw "invalid port"
  require (0 < p && p < 65536) "invalid port"
  if s.startsWith "[" then
    let some ip := Std.Net.IPv6Addr.ofString host | throw "invalid IPv6"
    return .v6 ⟨ip,p.toUInt16⟩
  let some ip := Std.Net.IPv4Addr.ofString host | throw "invalid IPv4"
  return .v4 ⟨ip,p.toUInt16⟩

private def safeHeader (k v : String) (auth := false) := headerOK k v &&
  !(["connection","host","cookie","transfer-encoding","te","upgrade","trailer","expect",
     "content-length","content-type","proxy-authorization","accept","forwarded","keep-alive","proxy-connection"].contains k.toLower) &&
  (auth || k.toLower != "authorization") && !k.toLower.startsWith "mcp-" &&
  !k.toLower.startsWith "x-forwarded-"

private def fields (j : Json) (k : String) : Check Fields := do
  (entries (← table j k)).mapM fun (key,v) => do
    let .str value := v | throw s!"expected string in {k}"
    return (key,value)

private def credential (ui : Base) (id : CredentialId) (j : Json) : Check Vault.Credential := do
  let kind := str j "type"
  if kind == "static" then
    only j "type token_file header prefix"
    let name ← parse j "header" (some "Authorization")
    let pre ← parse j "prefix" (some (if name.toLower == "authorization" then "Bearer " else ""))
    require (safeHeader name pre true) "invalid credential header"
    return .fixed (← file j "token_file") name pre
  let dynamic := kind == "oauth_dcr"
  require (dynamic || kind == "oauth_static") "invalid credential type"
  only j ("type auth_server auth_url token_url revocation_url registration_url scopes resource redirect_uri extra_auth_params " ++
    if dynamic then "client_name" else "client_id client_secret_file")
  let client ← if dynamic then parse j "client_name" (some "oauth-broker") else parse j "client_id"
  let callback ← parse j "redirect_uri" (some (ui.url ++ "/auth/callback/" ++ id.text))
  let issuer := str j "auth_server"
  let authorize := str j "auth_url"
  let token := str j "token_url"
  require (!client.isEmpty && httpUrl callback) "invalid OAuth client or callback"
  for key in ["auth_url","token_url","registration_url","revocation_url","auth_server","resource"] do
    if !(get j key).isNull then require (httpUrl (str j key)) s!"invalid {key}"
  require (if issuer.isEmpty then !authorize.isEmpty && !token.isEmpty &&
    (!dynamic || !(str j "registration_url").isEmpty) else
    authorize.isEmpty && token.isEmpty && (str j "registration_url").isEmpty &&
    (str j "revocation_url").isEmpty && (Base.parse issuer).isSome) "invalid OAuth endpoint mode"
  let extra ← fields j "extra_auth_params"
  require (extra.all fun (k,_) => !["state","redirect_uri","response_type","scope","client_id","resource",
    "code_challenge","code_challenge_method"].contains k) "reserved OAuth parameter"
  return .oauth {
    client, dynamic, callback, issuer, authorize, token, extra,
    secretFile := ← optionalFile j "client_secret_file", scopes := ← parse j "scopes" (some []),
    revoke := str j "revocation_url", register := str j "registration_url", resource := str j "resource",
    declaredCallback := str j "redirect_uri"}

private def config (j : Json) : Check Config := do
  only j "server mcp storage ui credentials upstreams clients endpoints"
  let server ← table j "server"
  only server "mcp_listen ui_listen max_mcp_connections max_ui_connections max_request_body_bytes max_concurrent_rpc max_concurrent_streams refresh_margin_secs upstream_oauth_ttl_secs rpc_json_total_timeout_secs connect_timeout_secs rpc_header_timeout_secs stream_idle_timeout_secs header_read_timeout_secs downstream_sse_write_timeout_secs graceful_shutdown_secs"
  let mcpAddr ← listen (← parse server "mcp_listen" (some "127.0.0.1:8080"))
  let uiAddr ← listen (← parse server "ui_listen" (some "127.0.0.1:8092"))
  require (toString mcpAddr != toString uiAddr) "duplicate listen address"
  let m ← table j "mcp"
  let u ← table j "ui"
  let store ← table j "storage"
  only store "dir vault_key_file"
  only u "public_base_url operator_token_file title"
  only m "public_base_url signing_key_file previous_signing_key_file tv_login_ttl_secs access_token_ttl_secs refresh_token_ttl_secs max_grant_lifetime_secs title allowed_origins"
  let mcp ← base m
  let ui ← base u
  let hostname := fun (b : Base) =>
    ((Std.Http.URI.parse? b.url >>= (·.authority)).map (fun a => (toString a.host).toLower)).getD ""
  require (![hostname mcp,hostname ui].contains "localhost") "use a literal loopback IP"
  require (hostname mcp != hostname ui) "separate admin and MCP hostnames required for cookie isolation"
  let origins : List String ← parse m "allowed_origins" (some [])
  require (origins.all fun s => (Base.parse s).any (·.origin == s)) "invalid allowed_origin"
  let lifetime : Auth.Lifetime := ⟨← num m "tv_login_ttl_secs" 300, ← num m "access_token_ttl_secs" 3600,
    ← num m "refresh_token_ttl_secs" 2592000, ← num m "max_grant_lifetime_secs" 7776000⟩
  let credentials ← (entries (← table j "credentials")).mapM fun (k,v) => do
    let id ← idOf .credential k
    return (id,← credential ui id v)
  let connectTimeout ← num server "connect_timeout_secs" 10
  let rpcHeader ← num server "rpc_header_timeout_secs" 30
  let idle ← num server "stream_idle_timeout_secs" 300
  let timeout ← num server "rpc_json_total_timeout_secs" 120
  let upstreams : List Vault.Upstream ← (entries (← table j "upstreams")).mapM fun (k,v) => do
    only v "url credential protocol extra_headers extra_header_files timeouts"
    let id ← idOf .upstream k
    let url := str v "url"
    let protocol ← parse v "protocol" (some "auto")
    require (httpUrl url && ["auto","2026-07-28","2025-11-25"].contains protocol) s!"bad upstream {k}"
    let cred ← if (get v "credential").isNull then pure none else do
      let name ← idOf .credential (str v "credential")
      require (credentials.lookup name).isSome s!"unknown credential for {k}"
      pure (some name)
    let headers ← fields v "extra_headers"
    let files ← fields v "extra_header_files"
    let sensitive := ["key","token","secret","auth","password","cookie","credential","bearer","session","signature"]
    require (headers.all fun (name,_) => !sensitive.any (fun x => name.toLower.contains x))
      "store sensitive header values in extra_header_files"
    let custom := headers ++ files
    require (custom.all (fun (n,x) => safeHeader n x) && (custom.map fun p => p.1.toLower).Nodup)
      s!"unsafe headers for {k}"
    for (_,p) in files do discard <| path p
    let ts ← table v "timeouts"
    only ts "rpc_json_total_timeout_secs rpc_header_timeout_secs stream_idle_timeout_secs"
    return ⟨id,url,cred,protocol,headers,files,← num ts "rpc_json_total_timeout_secs" timeout,
      connectTimeout, ← num ts "rpc_header_timeout_secs" rpcHeader, ← num ts "stream_idle_timeout_secs" idle⟩
  let clients : List (Auth.Client String) ← (entries (← table j "clients")).mapM fun (k,v) => do
    only v "client_secret_file redirect_uris revocation_epoch"
    let redirects : List String ← parse v "redirect_uris"
    let redirects ← redirects.mapM fun url => expectValue (Redirect.parse url) s!"invalid redirect for {k}"
    require (!redirects.isEmpty) "at least one registered redirect is required"
    return ⟨← idOf .client k, ← file v "client_secret_file", redirects, ← num v "revocation_epoch" 0 0⟩
  let endpoints : List Endpoint ← (entries (← table j "endpoints")).mapM fun (k,v) => do
    only v "path upstreams clients client_revocation_epochs allow_legacy_2025 max_concurrent_subscriptions max_subscriptions_per_caller max_fan_out_items max_fan_out_bytes"
    let p := str v "path"
    require (cleanPath p && !["/healthz","/authorize","/authorize/poll","/token"].contains p &&
      !p.startsWith "/.well-known/") s!"bad endpoint path for {k}"
    let ids ← (← parse (α := List String) v "upstreams").mapM (idOf .upstream)
    let members ← (← parse (α := List String) v "clients").mapM (idOf .client)
    require (!ids.isEmpty && !members.isEmpty && ids.Nodup && members.Nodup &&
      ids.all (fun id => upstreams.any (·.id == id)) &&
      members.all (fun id => clients.any (·.id == id))) s!"invalid members or upstreams in {k}"
    let epochs ← (entries (← table v "client_revocation_epochs")).mapM fun (name,epoch) => do
      let id ← idOf .client name
      require (members.contains id) "unknown revocation target"
      return (id, ← epoch.getNat?)
    let resource := Auth.Resource.mk (← idOf .endpoint k) (mcp.url ++ p) members epochs
    return ⟨resource, p, ids, ← parse v "allow_legacy_2025" (some true),
      ← num v "max_fan_out_items" 4096, ← num v "max_fan_out_bytes" 8388608,
      ← num v "max_concurrent_subscriptions" 16, ← num v "max_subscriptions_per_caller" 4⟩
  require (!endpoints.isEmpty && (endpoints.map (·.path)).Nodup) "missing or duplicate endpoint"
  let maxStreams ← num server "max_concurrent_streams" 64
  let demand := (endpoints.map fun e => e.subscriptions * e.upstreams.length).sum
  require (demand ≤ maxStreams) s!"max_concurrent_streams must be at least {demand}"
  let signing ← file m "signing_key_file"
  let previous ← optionalFile m "previous_signing_key_file"
  let vaultKey ← file store "vault_key_file"
  let operatorFile ← file u "operator_token_file"
  require (decide (([signing,vaultKey,operatorFile] ++ previous.toList ++ clients.map (·.secret)).Nodup))
    "secret paths must be distinct"
  return {
    mcp, ui, mcpAddr, uiAddr, clients, credentials, upstreams, endpoints, lifetime, origins,
    signing, previous, vaultKey, operatorFile, dir := ← file store "dir",
    title := ← parse u "title" (some "mcp-gateway"),
    maxBody := ← num server "max_request_body_bytes" 1048576,
    headerTimeout := ← num server "header_read_timeout_secs" 30,
    writeTimeout := ← num server "downstream_sse_write_timeout_secs" 30,
    shutdown := ← num server "graceful_shutdown_secs" 10,
    maxMcp := ← num server "max_mcp_connections" 512, maxUi := ← num server "max_ui_connections" 64,
    maxRpc := ← num server "max_concurrent_rpc" 256, maxStreams,
    margin := ← num server "refresh_margin_secs" 300 0, flowTtl := ← num server "upstream_oauth_ttl_secs" 600 }

def read (filename : String) : IO Config := do
  let input := Lean.Parser.mkInputContext (← IO.FS.readFile filename) filename
  let .ok t ← (Lake.Toml.loadToml input).toBaseIO | throw (IO.userError "invalid TOML")
  IO.ofExcept <| convert (.table .missing t) >>= config

end Config
end Gateway
