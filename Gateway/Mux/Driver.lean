import Gateway.Mux.Protocol

namespace Gateway.Mux
open Weblib Lean

structure Port where
  idleTimeout : UpstreamId → Nat
  mode : UpstreamId → String
  send : UpstreamId → String → Fields → String → IO (Except TransportError Reply)
  stream : UpstreamId → Fields → String → Nat → IO Reader
  policy : UpstreamId → String → Bool := fun _ _ => true

structure Session where
  upstream : UpstreamId
  grant : String
  expires : Nat
  version : String
  sid : String
  hello : Json

structure Context where
  gid : String
  expires : Nat
  upstreams : List UpstreamId
  allowLegacy : Bool
  maxItems : Nat
  maxBytes : Nat

structure Driver where
  port : Port
  sessions : Std.Mutex (List Session)
  owners : Std.Mutex (List Ownership)

abbrev Rpc := ExceptT TransportError IO

def common := [("Content-Type","application/json"),("Accept","application/json, text/event-stream")]

def events (body : String) : List Json := Id.run do
  let mut out := []
  for block in (body.replace "\r\n" "\n").splitOn "\n\n" do
    let lines := (block.splitOn "\n").filterMap fun s =>
      if s.startsWith "data:" then some (s.drop 5).toString else none
    if let .ok v := Json.parse (String.intercalate "\n" lines) then out := v :: out
  return out.reverse

private def parseReply (r : Reply) (id : Json) : Option Json := do
  let media := field r.headers "content-type"
  let values := if media.startsWith "text/event-stream" then events r.body
    else if media.startsWith "application/json" then (Json.parse r.body).toOption.toList else []
  let [j] := values.filter (fun v => get v "id" == id && str v "jsonrpc" == "2.0") | none
  guard ((get j "result").getObj?.isOk != (get j "error").getObj?.isOk)
  return j

private def send (d : Driver) (u : UpstreamId) (headers : Fields) (j : Json) : Rpc Reply := do
  let r ← (d.port.send u "POST" (common ++ headers) j.compress : Rpc Reply)
  if r.status == 401 || r.status == 403 then throw .denied
  if r.status == 429 || r.status ≥ 500 then throw .unavailable
  return r

private def modern (d : Driver) (u : UpstreamId) (id : Json) (m : String) (p : Json) (hints : Fields) :
    Rpc Reply := do
  let md := put (get p "_meta") versionKey (.str current)
  let md := if (get md capsKey).getObj?.isOk then md else put md capsKey (obj [])
  let target := (nameField m).toList.map fun key => ("Mcp-Name",encodeName (str p key))
  send d u ([("Mcp-Protocol-Version",current),("Mcp-Method",m)] ++ target ++ hints)
    (requestBody id m (put p "_meta" md))

private def initializeLegacy (d : Driver) (u : UpstreamId) (ctx : Context) (time : Nat) : Rpc Session := do
  let id := toJson 0
  let p := obj [("protocolVersion",.str "2025-11-25"),("clientInfo",info),("capabilities",obj [])]
  let r ← send d u [] (requestBody id "initialize" p)
  let some j := parseReply r id | throw .invalidReply
  let result := get j "result"
  let version := str result "protocolVersion"
  unless legacyVersions.contains version do throw .invalidReply
  let session := r.headers.filter (·.1 == "mcp-session-id")
  if session.length > 1 then throw .invalidReply
  let headers := ("Mcp-Protocol-Version",version)::session
  let ack ← send d u headers (obj [("jsonrpc",.str "2.0"),("method",.str "notifications/initialized")])
  unless ack.status ≥ 200 && ack.status < 300 do throw .invalidReply
  return ⟨u,ctx.gid,min ctx.expires (time+900),version,field session "mcp-session-id",result⟩

private def probe (d : Driver) (u : UpstreamId) (ctx : Context) (time : Nat) : Rpc Session := do
  if d.port.mode u == "auto" then
    let id := toJson 0
    let r ← modern d u id "server/discover" (obj []) []
    let j := (parseReply r id).getD .null
    if r.status == 200 && (get j "result").getObj?.isOk then
      return ⟨u,"",time+300,current,"",get j "result"⟩
    let code := ((get (get j "error") "code").getInt?).toOption.getD 0
    if [-32020,-32021,-32602].contains code ||
      !([400,404].contains r.status || [-32601,-32022].contains code) then throw .invalidReply
  initializeLegacy d u ctx time

def sessionFor (d : Driver) (ctx : Context) (u : UpstreamId) : Rpc Session := do
  let time ← now
  if d.port.mode u == current then return ⟨u,"",time,current,"",.null⟩
  let matchesSession := fun (s : Session) => s.upstream == u && (s.grant.isEmpty || s.grant == ctx.gid)
  if let some s ← d.sessions.atomically do
    modify (List.filter (fun s => time < s.expires))
    return (← getThe (List Session)).find? matchesSession
  then return s
  let session ← probe d u ctx time
  d.sessions.atomically do
    modify fun sessions => session :: ((sessions.filter (!matchesSession ·)).take 1023)
  return session

private def legacy (d : Driver) (session : Session) (c : Call) (id : Json) : Rpc Reply := do
  let sid := if session.sid.isEmpty then [] else [("Mcp-Session-Id",session.sid)]
  let headers := ("Mcp-Protocol-Version",session.version)::sid
  send d session.upstream headers (requestBody id c.method (remove c.params "_meta"))

def call (d : Driver) (ctx : Context) (u : UpstreamId) (c : Call) : Rpc Json := do
  unless ctx.upstreams.contains u do throw .denied
  let id := Json.str (← randomText 16)
  let s ← sessionFor d ctx u
  let r ← if s.version == current then modern d u id c.method c.params c.hints
    else if c.method == "server/discover" then return rpc id "result" s.hello
    else do
      let r ← legacy d s c id
      if r.status == 404 && !s.sid.isEmpty then
        d.sessions.atomically do modify (List.filter (fun x => x.sid != s.sid || x.upstream != u))
        legacy d (← sessionFor d ctx u) c id
      else pure r
  let some j := parseReply r id | throw .invalidReply
  return j

end Gateway.Mux
