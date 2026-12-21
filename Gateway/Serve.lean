import Gateway.Web.Streams
import Std.Async.Signal

namespace Gateway.Web
open Transport Lean

private def protectedPath (b : Base) (ep : Endpoint) :=
  "/.well-known/oauth-protected-resource" ++ b.path ++ ep.path

private def mcp (app : App) (ep : Endpoint) (req : Input) : IO Answer := do
  let s := app.rt.auth
  let time ← now
  let b := app.rt.config.mcp
  let metaUrl := b.origin ++ protectedPath b ep
  let unauthorized := Reply.mk 401 [("www-authenticate","Bearer resource_metadata=\"" ++ metaUrl ++ "\"")] ""
  if req.bearer.isEmpty then return .fixed unauthorized
  let some v := Auth.validate s.keys .access req.bearer | return .fixed unauthorized
  let some c := s.clients.find? (·.id.text == v.claims.cid) | return .fixed unauthorized
  let some grant := v.enter ep.resource c time s.lifetime.absolute | return .fixed unauthorized
  unless req.method == "POST" do return .fixed ⟨405,[("allow","POST")],""⟩
  unless ((req.header "content-type").splitOn ";").head?.any
    (fun mime => mime.trimAscii.toString.toLower == "application/json") do
    return .fixed (problem 415 "invalid_media_type")
  match Mux.parseCall ep.legacy req.headers req.body with
  | .error reply => return .fixed reply
  | .ok call => runCall app ep grant call

def route (app : App) (isAdmin : Bool) (req : Input) : IO Answer := do
  let rt := app.rt
  let cfg := rt.config
  let b := if isAdmin then cfg.ui else cfg.mcp
  if req.method == "GET" && ["/healthz",b.path ++ "/healthz"].contains req.path then
    return .fixed ⟨200,[],"ok"⟩
  if (req.header "host").toLower != b.host.toLower then return .fixed (problem 400 "invalid_host")
  let origin := req.header "origin"
  if !origin.isEmpty && origin != b.origin &&
    (isAdmin || !cfg.origins.contains origin) then return .fixed (problem 403 "invalid_origin")
  if !isAdmin && req.method == "GET" then
    if req.path == "/.well-known/oauth-authorization-server" ++ b.path then return .fixed (authMetadata rt.auth)
    for ep in cfg.endpoints do
      if req.path == protectedPath b ep ||
        (req.path == "/.well-known/oauth-protected-resource" && cfg.endpoints.length == 1) then
        return .fixed (resourceMetadata rt.auth ep)
  unless req.path == b.path || req.path.startsWith (b.path ++ "/") do return .fixed (problem 404 "not_found")
  let path := if req.path == b.path then "/" else (req.path.drop b.path.length).toString
  if isAdmin then return .fixed (← admin rt {req with path})
  match req.method,path with
  | "GET","/authorize" => return .fixed (← authorize rt req)
  | "GET","/authorize/poll" | "POST","/authorize/poll" => return .fixed (← poll rt req)
  | "POST","/token" => return .fixed (← token rt req)
  | _,_ =>
    let some ep := cfg.endpoints.find? (·.path == path) | return .fixed (problem 404 "not_found")
    mcp app ep req

open Std Async Http

private def render (answer : Answer) : Async (Response Body.Any) := do
  let utc := Std.Time.DateTime.ofTimestamp (← Std.Time.Timestamp.now) .UTC
  let dated := Response.ok.header! "date" utc.toRFC822String
  let .fixed r := answer | do
    let .stream pump := answer | throw (IO.userError "missing stream")
    let b := dated.header! "content-type" "text/event-stream"
      |>.header! "cache-control" "no-store" |>.header! "x-accel-buffering" "no"
    return b.body (Body.Any.ofBody (← Body.stream pump))
  let status := (Status.ofCode none r.status.toUInt16).getD .internalServerError
  let mut b := dated.status status
  let fallback := if (r.headers.lookup "content-security-policy").isSome then [] else
    [("content-security-policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")]
  for (k,v) in r.headers ++ fallback ++ [("cache-control","no-store"),("x-content-type-options","nosniff"),
      ("referrer-policy","no-referrer")] do
    let some next := b.header? k v | throw (IO.userError "invalid header")
    b := next
  return b.body (Body.Any.ofBody (← Body.Full.ofString r.body))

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
  onRequest h req := do
    let size := h.app.rt.config.maxBody
    let body : String ← try req.body.readAll (maximumSize := some size.toUInt64)
      catch _ => return ← render (.fixed (problem 413 "body_limit"))
    let some input := prepare req.line body | return ← render (.fixed (problem 400 "invalid_request"))
    let t ← IO.asTask (route h.app h.isAdmin input) .dedicated
    match ← Async.ofTask t with
    | .ok reply => render reply
    | .error _ => render (.fixed (problem 502 "gateway_error"))

def serve (rt : Runtime) : IO Unit := do
  let app ← App.create rt
  let cfg := rt.config
  Async.block do
    let term ← Signal.Waiter.mk .sigterm false
    let interrupt ← Signal.Waiter.mk .sigint false
    let headerTimeout : Std.Time.Millisecond.Offset := ⟨Int.ofNat (cfg.headerTimeout * 1000)⟩
    let panel ← Server.serve cfg.uiAddr (Listener.mk app true)
      {headerTimeout, generateDate := false, maxConnections := cfg.maxUi, maxBodySize := cfg.maxBody}
    let publicServer ← Server.serve cfg.mcpAddr (Listener.mk app false)
      {headerTimeout, generateDate := false, maxConnections := cfg.maxMcp, maxBodySize := cfg.maxBody}
    IO.println s!"MCP {cfg.mcp.url}   Admin {cfg.ui.url}"
    -- Wait for delivery of a signal, not completion of watcher registration.
    let onTerm ← term.wait
    let onInterrupt ← interrupt.wait
    discard <| Async.race (Async.ofAsyncTask onTerm) (Async.ofAsyncTask onInterrupt)
    term.stop
    interrupt.stop
    app.jobs.atomically do modify (List.map fun j => {j with cancelled := true})
    publicServer.shutdown
    panel.shutdown
    Async.race (do publicServer.waitShutdown; panel.waitShutdown)
      (sleep ⟨Int.ofNat (cfg.shutdown * 1000)⟩)

end Gateway.Web
