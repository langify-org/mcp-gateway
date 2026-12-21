import Gateway.Mux.Driver

namespace Gateway.Mux
open Weblib Lean

/-- Combine the supported capability flags from all upstreams. The legacy
initialization response disables downstream subscription support. -/
private def summary (caps : List Json) (legacy : Bool) :=
  let enabled := fun k flag => !legacy && caps.any (fun c => get (get c k) flag == .bool true)
  let flags := fun k => obj ([("listChanged",Json.bool (enabled k "listChanged"))] ++
    if k == "resources" then [("subscribe",.bool (enabled k "subscribe"))] else [])
  let keys := ["tools","prompts","resources","completions"] ++
    if legacy then [] else ["tasks","subscriptions"]
  obj <| keys.filterMap fun k => do
    let first ← caps.find? (fun c => (get c k).getObj?.isOk)
    return (k,if ["tools","prompts","resources"].contains k then flags k else get first k)

private def parallel (ctx : Context) (work : UpstreamId → Rpc α) : IO (List (UpstreamId × Except TransportError α)) := do
  let jobs ← ctx.upstreams.mapM (fun u => do return (u, ← IO.asTask (work u).run))
  return jobs.map fun (u,t) => (u,t.get.toOption.getD (.error .unavailable))

private def metadata (j : Json) (failed : List String) :=
  if failed.isEmpty then j else put j "_meta" (put (get j "_meta") "x-mcpgw/failedUpstreams" (toJson failed))

private def discover (d : Driver) (ctx : Context) (c : Call) : IO Reply := do
  let replies ← parallel ctx fun u => do
    let j ← call d ctx u {c with method := "server/discover",hints := []}
    let result := get j "result"
    unless (get result "capabilities").getObj?.isOk do throw .invalidReply
    return result
  let mut caps := []
  let mut hint : Hint := ⟨18446744073709551615,true⟩
  let mut failed := []
  let mut notes := []
  for (u,j) in replies do
    match j with
    | .ok result =>
      caps := get result "capabilities" :: caps
      hint := hint.meet (Hint.read result)
      unless (str result "instructions").isEmpty do notes := (u.text ++ ": " ++ str result "instructions") :: notes
    | .error _ => failed := u.text :: failed
  if failed.length == replies.length then return err c.id (-32002) "Discovery failed" 502
  if !failed.isEmpty then hint := ⟨0,false⟩
  let init := c.method == "initialize"
  let base := obj [("capabilities",summary caps.reverse (c.version != current))]
  let base := if notes.isEmpty then base else put base "instructions" (.str (String.intercalate "\n" notes.reverse))
  let versions := current :: (if ctx.allowLegacy then legacyVersions else [])
  let out := if init then put (put base "serverInfo" info) "protocolVersion" (.str c.version)
    else hint.apply <| put (put (put base "supportedVersions" (toJson versions))
      "_meta" (obj [("io.modelcontextprotocol/serverInfo",info)])) "resultType" (.str "complete")
  return json (rpc c.id "result" (metadata out failed.reverse))

structure Page where
  items : Array Json := #[]
  bytes : Nat := 0
  hint : Hint := ⟨18446744073709551615,true⟩

private def pages (d : Driver) (ctx : Context) (c : Call) (cat : Catalog) (u : UpstreamId) : Rpc Page := do
  let mut page : Page := {}
  let mut params := c.params
  let mut seen := []
  let owners ← d.owners.atomically do getThe (List Ownership)
  let time ← now
  for _ in [:128] do
    let result := get (← call d ctx u {c with params, hints := []}) "result"
    let .arr items := get result cat.items | throw .invalidReply
    page := {page with hint := page.hint.meet (Hint.read result)}
    for item in items do
      let name := str item cat.key
      if name.isEmpty then throw .invalidReply
      if cat.key == "name" && c.method == "tools/list" && !d.port.policy u name then continue
      let v := rename u cat.space cat.key item
      if cat.key == "taskId" && !owns owners ctx.gid (str v "taskId") time then continue
      let n := page.bytes + v.compress.utf8ByteSize + 1
      if page.items.size ≥ ctx.maxItems || n > ctx.maxBytes then throw .limit
      page := {page with items := page.items.push v,bytes := n}
    let cursor := str result "nextCursor"
    if cursor.isEmpty then return page
    if seen.contains cursor then throw .invalidReply
    seen := cursor :: seen
    params := put params "cursor" (.str cursor)
  throw .limit

private def fanOut (d : Driver) (ctx : Context) (c : Call) (cat : Catalog) : IO Reply := do
  unless (get c.params "cursor").isNull do return err c.id (-32602) "Gateway lists are already merged"
  let results ← parallel ctx (pages d ctx c cat)
  let mut out : Page := {}
  let mut failed := []
  for (u,r) in results do
    match r with
    | .error .limit => return err c.id (-32003) "List exceeds configured limit" 503
    | .error _ => failed := u.text :: failed
    | .ok p =>
      if out.items.size + p.items.size > ctx.maxItems || out.bytes + p.bytes > ctx.maxBytes then
        return err c.id (-32003) "List exceeds configured limit" 503
      out := ⟨out.items ++ p.items,out.bytes + p.bytes,out.hint.meet p.hint⟩
  if failed.length == results.length then return err c.id (-32002) "All upstreams failed" 502
  let j := obj [(cat.items,.arr out.items)]
  let hint := if failed.isEmpty && cat.key != "taskId" then out.hint else ⟨0,false⟩
  let result := if c.version == current then hint.apply (put j "resultType" (.str "complete")) else j
  return json (rpc c.id "result" (metadata result failed.reverse))

private def remember (d : Driver) (ctx : Context) (result : Json) : IO Unit := do
  let task := if str result "resultType" == "task" then result else get result "task"
  let key := str task "taskId"
  if key.isEmpty then return
  let time ← now
  d.owners.atomically do
    let active := (← getThe (List Ownership)).filter (time < ·.expires)
    unless active.any (·.target == key) do
      set (Ownership.mk ctx.gid key ctx.expires :: active.take 8191)

private def one (d : Driver) (ctx : Context) (c : Call) : IO Reply := do
  let some (t,p) := dispatch c | return err c.id (-32602) "Invalid qualified target"
  let denied := err c.id (-32005) "Target unavailable" 403
  unless ctx.upstreams.contains t.upstream do return denied
  if c.method == "tools/call" && !d.port.policy t.upstream t.localName then return denied
  if c.method.startsWith "tasks/" then
    let owners ← d.owners.atomically do getThe (List Ownership)
    unless owns owners ctx.gid (str c.params "taskId") (← now) do return denied
  match ← (call d ctx t.upstream {c with params := p}).run with
  | .error .denied => return err c.id (-32001) "Upstream authorization required" 403
  | .error _ => return err c.id (-32002) "Upstream failed" 502
  | .ok msg =>
    if !(get msg "error").isNull then return json (rpc c.id "error" (get msg "error"))
    let r := rewrite t.upstream (get msg "result")
    if c.method == "tools/call" then remember d ctx r
    let transient := str r "resultType" == "input_required" || c.method == "tasks/update" ||
      (c.params.getObjVal? "inputResponses").isOk
    let r := if transient then remove (remove r "cacheScope") "ttlMs"
      else if c.version == current && c.method == "resources/read" then (Hint.read r).apply r else r
    let r := if c.version == current && (str r "resultType").isEmpty
      then put r "resultType" (.str "complete") else r
    return json (rpc c.id "result" r)

def handle (d : Driver) (ctx : Context) (c : Call) : IO Reply := do
  if c.id.isNull then return {status := 202}
  if let some cat := catalog c.method then return ← fanOut d ctx c cat
  match c.method with
  | "server/discover" => discover d ctx c
  | "initialize" => if c.version != current then discover d ctx c else return err c.id (-32601) "Method not found"
  | "ping" => return json (rpc c.id "result" (obj []))
  | "tools/call" | "prompts/get" | "resources/read" | "completion/complete"
  | "tasks/get" | "tasks/update" | "tasks/cancel" | "tasks/result" => one d ctx c
  | _ => return err c.id (-32601) "Method not found"

end Gateway.Mux
