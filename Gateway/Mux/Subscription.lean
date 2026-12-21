import Gateway.Mux.Driver

namespace Gateway.Mux
open Weblib Lean

def subscriptionKey := "io.modelcontextprotocol/subscriptionId"
private def ack := "notifications/subscriptions/acknowledged"
private def switches := ["toolsListChanged","promptsListChanged","resourcesListChanged"]

structure Topics where
  flags : List String := []
  uris : List String := []
  tasks : List String := []

def Topics.json (t : Topics) := obj <|
  (t.flags.map fun k => (k,Json.bool true)) ++
  (if t.uris.isEmpty then [] else [("resourceSubscriptions",toJson t.uris)]) ++
  (if t.tasks.isEmpty then [] else [("taskIds",toJson t.tasks)])

private def topics (v : Json) : Option Topics := do
  guard v.getObj?.isOk
  for k in switches do
    guard ((get v k).isNull || (get v k).getBool?.isOk)
  let strings := fun k => if (get v k).isNull then some []
    else (fromJson? (α := List String) (get v k)).toOption
  let flags := switches.filter (get v · == .bool true)
  return ⟨flags,← strings "resourceSubscriptions",← strings "taskIds"⟩

def plan (ctx : Context) (owners : List Ownership) (time : Nat) (c : Call) :
    Option (List (UpstreamId × Topics)) := do
  let t ← topics (get c.params "notifications")
  guard (c.version == current && t.uris.length + t.tasks.length ≤ 1024)
  let uris ← t.uris.mapM (resolve .uri)
  let tasks ← t.tasks.mapM (resolve .name)
  guard ((uris ++ tasks).all (ctx.upstreams.contains ·.upstream))
  guard (t.tasks.all fun key => owns owners ctx.gid key time)
  return ctx.upstreams.filterMap fun u =>
    let names := fun (xs : List Target) => (xs.filter (·.upstream == u)).map (·.localName)
    let localTopics := Topics.mk t.flags (names uris) (names tasks)
    if (entries localTopics.json).isEmpty then none else some (u,localTopics)

structure Feed where
  id : Json
  upstream : UpstreamId
  read : Reader
  lastActivity : Nat
  idleTimeout : Nat
  requested : Topics
  honored : Option Topics := none
  headers : List String := []
  ready : Bool := false
  line : ByteArray := .empty
  dataLines : List String := []
  size : Nat := 0
  ended : Bool := false

def subscribe (d : Driver) (ctx : Context) (c : Call) (u : UpstreamId) (t : Topics) : IO Feed := do
  let .ok session ← (sessionFor d ctx u).run | throw (IO.userError "protocol probe failed")
  unless session.version == current do throw (IO.userError "legacy subscription")
  let id := Json.str (← randomText 16)
  let params := put c.params "notifications" t.json
  let hs := [("Mcp-Method",c.method),("Mcp-Protocol-Version",current)] ++ common
  let read ← d.port.stream u hs (requestBody id c.method params).compress (max 1 (ctx.expires - (← now)))
  return {id,upstream := u,read,requested := t,lastActivity := ← IO.monoMsNow,idleTimeout := d.port.idleTimeout u}

private def onFrame (s : Feed) (v : Json) : IO (Feed × Option Json) := do
  let m := str v "method"
  let p := get v "params"
  unless str v "jsonrpc" == "2.0" do throw (IO.userError "invalid frame")
  if get v "id" == s.id then return ({s with ended := true},none)
  unless (get v "id").isNull do return (s,none)
  if m == ack && s.honored.isNone then
    let some offered := topics (get p "notifications") | throw (IO.userError "invalid acknowledgment")
    let allowed : Topics := ⟨offered.flags.filter s.requested.flags.contains,
      offered.uris.filter s.requested.uris.contains,offered.tasks.filter s.requested.tasks.contains⟩
    return ({s with honored := some allowed},none)
  let some t := s.honored | return (s,none)
  let allowed : Bool := match m with
    | "notifications/tools/list_changed" => t.flags.contains "toolsListChanged"
    | "notifications/resources/list_changed" => t.flags.contains "resourcesListChanged"
    | "notifications/prompts/list_changed" => t.flags.contains "promptsListChanged"
    | "notifications/resources/updated" => t.uris.contains (str p "uri")
    | "notifications/tasks" | "notifications/tasks/status" =>
      let ids := [str p "taskId",str (get p "task") "taskId"] |>.filter (!·.isEmpty)
      !ids.isEmpty && ids.all t.tasks.contains
    | _ => false
  unless allowed do return (s,none)
  let payload := if m == "notifications/resources/updated" then rename s.upstream .uri "uri" p
    else rewrite s.upstream p
  return (s,some (put v "params" payload))

/-- Keep raw bytes until a complete line, including across split UTF-8 sequences. -/
def Feed.step (f : Feed) : IO (Feed × Array Json) := do
  let some chunk ← f.read 0 | return ({f with ended := true},#[])
  let time ← IO.monoMsNow
  if time - f.lastActivity ≥ f.idleTimeout * 1000 then throw (IO.userError "idle stream")
  let mut s := if chunk.isEmpty then f else {f with lastActivity := time}
  let mut out := #[]
  for b in chunk do
    if s.ended then break
    if s.size ≥ 1048576 then throw (IO.userError "event too large")
    s := {s with size := s.size + 1}
    if b != 10 then
      s := {s with line := s.line.push b}
      continue
    let some text := String.fromUTF8? s.line | throw (IO.userError "invalid event encoding")
    let line := (text.dropEndWhile (· == '\r')).toString
    s := {s with line := .empty}
    if !s.ready then
      if !line.isEmpty then
        s := {s with headers := line.toLower :: s.headers}
      else
        unless s.headers.getLast?.any (fun h => h.startsWith "http/1.1 200 " || h.startsWith "http/1.0 200 ") &&
          s.headers.any (·.startsWith "content-type: text/event-stream") do
          throw (IO.userError "expected SSE")
        s := {s with ready := true, size := 0}
    else if line.isEmpty then
      if !s.dataLines.isEmpty then
        let .ok j := Json.parse (String.intercalate "\n" s.dataLines.reverse) | throw (IO.userError "bad event")
        let (next,event) ← onFrame s j
        s := next
        if let some msg := event then out := out.push msg
      s := {s with dataLines := [],size := 0}
    else if line.startsWith "data:" then
      s := {s with dataLines := (line.drop 5).toString :: s.dataLines}
  return (s,out)

def stamp (id j : Json) : Json :=
  let p := get j "params"
  put j "params" (put p "_meta" (put (get p "_meta") subscriptionKey id))

def acknowledge (id : Json) (feeds : List Feed) :=
  let all := feeds.foldl (fun (acc : Topics) f =>
    let t := f.honored.getD {}
    let names := fun (sp : Space) (xs : List String) => xs.filterMap fun name =>
      if h : name ≠ "" then some (qualify sp ⟨f.upstream,name,h⟩) else none
    Topics.mk (acc.flags ++ t.flags).eraseDups (acc.uris ++ names .uri t.uris)
      (acc.tasks ++ names .name t.tasks)) {}
  stamp id <| obj [("jsonrpc",.str "2.0"),("method",.str ack),("params",obj [("notifications",all.json)])]

def complete (id : Json) :=
  rpc id "result" (obj [("resultType",.str "complete"),("_meta",obj [(subscriptionKey,id)])])

end Gateway.Mux
