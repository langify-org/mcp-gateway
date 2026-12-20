import Gateway.Web.Admin
import Gateway.Mux.Dispatch

namespace Gateway.Web
open Weblib Lean

structure App where
  rt : Runtime
  mux : Mux.Driver
  jobs : Std.Mutex (List ((String × String) × Bool))

def App.create (rt : Runtime) : IO App := do
  let upstream := fun id => rt.config.upstreams.find? (·.id == id)
  let port : Mux.Port := {
    mode := fun id => ((upstream id).map (·.protocol)).getD ""
    send := fun id verb fields body => do
      let some u := upstream id | return .error .denied
      try return .ok (← Vault.send rt.vault u verb fields body)
      catch _ => return .error .unavailable }
  return ⟨rt,⟨port,← Std.Mutex.new [],← Std.Mutex.new []⟩,← Std.Mutex.new []⟩

private def runCall (app : App) (ep : Endpoint) {c : Auth.Client String} {time limit : Nat}
    (grant : Auth.Grant .access ep.resource c time limit) (call : Mux.Call) : IO Reply := do
  let t := grant.claims
  let ctx : Mux.Context := ⟨t.gid,t.exp,ep.upstreams,ep.legacy,ep.maxItems,ep.maxBytes⟩
  if call.id.isNull then
    if call.method == "notifications/cancelled" then
      let key := (t.gid,(get call.params "requestId").compress)
      app.jobs.atomically do
        modify (List.map fun (k,b) => (k,b || k == key))
    return {status := 202}
  let key := (t.gid,call.id.compress)
  let admitted ← app.jobs.atomically do
    let jobs ← getThe (List ((String × String) × Bool))
    if jobs.length ≥ app.rt.config.maxRpc || (jobs.lookup key).isSome then return false
    set ((key,false)::jobs)
    return true
  unless admitted do return Mux.err call.id (-32003) "Busy or duplicate request ID" 503
  try
    let reply ← Mux.handle app.mux ctx call
    let cancelled ← app.jobs.atomically do
      return ((← getThe (List ((String × String) × Bool))).lookup key).getD true
    if cancelled then return Mux.err call.id (-32800) "Cancelled" 200
    return reply
  finally
    app.jobs.atomically do modify (List.filter (·.1 != key))

private def protectedPath (b : Base) (ep : Endpoint) :=
  "/.well-known/oauth-protected-resource" ++ b.path ++ ep.path

private def mcp (app : App) (ep : Endpoint) (req : Input) : IO Reply := do
  let s := app.rt.auth
  let time ← now
  let b := app.rt.config.mcp
  let metaUrl := b.origin ++ protectedPath b ep
  let unauthorized := Reply.mk 401 [("www-authenticate","Bearer resource_metadata=\"" ++ metaUrl ++ "\"")] ""
  if req.bearer.isEmpty then return unauthorized
  for c in s.clients do
    let some grant := Auth.enter s.keys .access ep.resource c time s.lifetime.absolute req.bearer | continue
    unless req.method == "POST" do return ⟨405,[("allow","POST")],""⟩
    unless (req.header "content-type").toLower.startsWith "application/json" do return problem 415 "invalid_media_type"
    match Mux.parseCall ep.legacy req.headers req.body with
    | .error reply => return reply
    | .ok call => return ← runCall app ep grant call
  return unauthorized

def route (app : App) (isAdmin : Bool) (req : Input) : IO Reply := do
  let rt := app.rt
  let cfg := rt.config
  let b := if isAdmin then cfg.ui else cfg.mcp
  if req.method == "GET" && ["/healthz",b.path ++ "/healthz"].contains req.path then
    return ⟨200,[],"ok"⟩
  if (req.header "host").toLower != b.host.toLower then return problem 400 "invalid_host"
  let origin := req.header "origin"
  if !origin.isEmpty && origin != b.origin &&
    (isAdmin || !cfg.origins.contains origin) then return problem 403 "invalid_origin"
  if !isAdmin && req.method == "GET" then
    if req.path == "/.well-known/oauth-authorization-server" ++ b.path then return authMetadata rt.auth
    for ep in cfg.endpoints do
      if req.path == protectedPath b ep ||
        (req.path == "/.well-known/oauth-protected-resource" && cfg.endpoints.length == 1) then
        return resourceMetadata rt.auth ep
  unless req.path == b.path || req.path.startsWith (b.path ++ "/") do return problem 404 "not_found"
  let path := if req.path == b.path then "/" else (req.path.drop b.path.length).toString
  if isAdmin then return ← admin rt {req with path}
  match req.method,path with
  | "GET","/authorize" => authorize rt req
  | "GET","/authorize/poll" | "POST","/authorize/poll" => poll rt req
  | "POST","/token" => token rt req
  | _,_ =>
    let some ep := cfg.endpoints.find? (·.path == path) | return problem 404 "not_found"
    mcp app ep req

open Std Async Http

private def render (r : Reply) : Async (Response Body.Full) := do
  let status := (Status.ofCode none r.status.toUInt16).getD .internalServerError
  let mut b := Response.ok.status status
  for (k,v) in r.headers ++ [("cache-control","no-store"),("x-content-type-options","nosniff"),
      ("referrer-policy","no-referrer"),("content-security-policy","default-src 'none'; frame-ancestors 'none'; form-action 'self'")] do
    let some next := b.header? k v | return ← Response.internalServerError.text "Invalid response"
    b := next
  return b.body (← Body.Full.ofString r.body)

private def prepare (line : Request.Head) (body : String) : Option Input := do
  let .originForm _ _ := line.uri | none
  let raw := toString line.uri
  let (path,q) := (split raw "?").getD (raw,"")
  let headers := line.headers.toList.map fun (k,v) => ((toString k).toLower,toString v)
  guard ((headers.map Prod.fst).eraseDups.length == headers.length)
  return ⟨toString line.method,path,← parseForm q,headers,body⟩

private structure Listener where
  app : App
  isAdmin : Bool

instance : Server.Handler Listener where
  ResponseBody := Body.Full
  onRequest h req := do
    let size := h.app.rt.config.maxBody
    let body : String ← try req.body.readAll (maximumSize := some size.toUInt64)
      catch _ => return ← render (problem 413 "body_limit")
    let some input := prepare req.line body | return ← render (problem 400 "invalid_request")
    let t ← IO.asTask (route h.app h.isAdmin input) .dedicated
    match ← Async.ofTask t with
    | .ok reply => render reply
    | .error _ => render (problem 502 "gateway_error")

def serve (rt : Runtime) : IO Unit := do
  let app ← App.create rt
  let cfg := rt.config
  Async.block do
    let _admin ← Server.serve cfg.uiAddr (Listener.mk app true)
      {maxConnections := cfg.maxUi, maxBodySize := cfg.maxBody}
    let publicServer ← Server.serve cfg.mcpAddr (Listener.mk app false)
      {maxConnections := cfg.maxMcp, maxBodySize := cfg.maxBody}
    IO.println s!"MCP {cfg.mcp.url}   Admin {cfg.ui.url}"
    publicServer.waitShutdown

end Gateway.Web
