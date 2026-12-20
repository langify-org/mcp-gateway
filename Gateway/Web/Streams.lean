import Gateway.Mux.Subscription
import Gateway.Mux.Dispatch
import Gateway.Web.Admin

namespace Gateway.Web
open Std Async Http Weblib Lean

inductive Answer where
  | fixed (r : Reply)
  | stream (pump : Body.Stream → Async Unit)

structure Job where
  grant : String
  id : Json
  endpoint : EndpointName
  streams : Nat
  cancelled : Bool := false

structure App where
  rt : Runtime
  mux : Mux.Driver
  jobs : Std.Mutex (List Job)

def App.create (rt : Runtime) : IO App := do
  let upstream := fun id => rt.config.upstreams.find? (·.id == id)
  let port : Mux.Port := {
    mode := fun id => ((upstream id).map (·.protocol)).getD ""
    stream := fun id fields body ttl => do
      let some u := upstream id | throw (IO.userError "unknown upstream")
      Vault.subscribe rt.vault u fields body ttl
    send := fun id verb fields body => do
      let some u := upstream id | return .error .denied
      try return .ok (← Vault.send rt.vault u verb fields body)
      catch _ => return .error .unavailable }
  return ⟨rt,⟨port,← Std.Mutex.new [],← Std.Mutex.new []⟩,← Std.Mutex.new []⟩

def Job.sameRequest (j other : Job) := j.grant == other.grant && j.id == other.id

private def reserve (app : App) (ep : Endpoint) (job : Job) : IO Bool := app.jobs.atomically do
  let jobs ← getThe (List Job)
  if jobs.any job.sameRequest then return false
  let active := jobs.filter (·.streams > 0)
  if job.streams == 0 then
    if jobs.length - active.length ≥ app.rt.config.maxRpc then return false
  else
    if (active.map (·.streams)).sum + job.streams > app.rt.config.maxStreams ||
      (active.filter (·.endpoint == ep.resource.id)).length ≥ ep.subscriptions ||
      (active.filter (·.grant == job.grant)).length ≥ ep.perCaller then return false
  set (job :: jobs)
  return true

private def release (app : App) (j : Job) : IO Unit :=
  app.jobs.atomically do modify (List.filter (!j.sameRequest ·))

private def stopped (app : App) (j : Job) : IO Bool := app.jobs.atomically do
  return ((← getThe (List Job)).find? j.sameRequest).all (·.cancelled)

private def emit (out : Body.Stream) (line : String) : Async Unit :=
  Async.race (out.send {data := line.toUTF8}) (do
    sleep 10000
    throw (IO.userError "slow downstream reader"))

private def event (out : Body.Stream) (j : Json) := emit out ("data: " ++ j.compress ++ "\n\n")

private def pump (app : App) (job : Job) (ctx : Mux.Context) (feeds : List Mux.Feed) (out : Body.Stream) :
    Async Unit := do
  try
    let start ← IO.monoMsNow
    let mut last := start
    let mut active := feeds
    let mut sent := false
    let mut buffer := #[]
    while true do
      if ← out.isClosed then return ()
      let ms ← IO.monoMsNow
      if (← now) ≥ ctx.expires || (← stopped app job) then break
      let mut next := []
      for f in active do
        if f.ended then
          if !sent then next := f :: next
          continue
        if sent == false && f.honored.isSome then
          next := f :: next
          continue
        let (f,events) ← f.step
        if !f.ended || (!sent && f.honored.isSome) then next := f :: next
        buffer := buffer ++ events
      active := next.reverse
      if !sent && (ms - start > 10000 || active.all (·.honored.isSome)) then
        active := active.filter (·.honored.isSome)
        event out (Mux.acknowledge job.id active)
        sent := true
      if sent then
        for msg in buffer do event out (Mux.stamp job.id msg)
        buffer := #[]
        if active.isEmpty then break
        if ms - last ≥ 15000 then
          emit out ": keepalive\n\n"
          last := ms
      sleep 15
    if !sent then event out (Mux.acknowledge job.id [])
    event out (Mux.complete job.id)
  finally
    release app job

def runCall (app : App) (ep : Endpoint) {c : Auth.Client String} {time limit : Nat}
    (grant : Auth.Grant .access ep.resource c time limit) (call : Mux.Call) : IO Answer := do
  let t := grant.claims
  let ctx : Mux.Context := ⟨t.gid,t.exp,ep.upstreams,ep.legacy,ep.maxItems,ep.maxBytes⟩
  if call.id.isNull then
    if call.method == "notifications/cancelled" then
      let id := get call.params "requestId"
      app.jobs.atomically do
        modify (List.map fun j => if j.grant == t.gid && j.id == id then {j with cancelled := true} else j)
    return .fixed {status := 202}
  let busy := Answer.fixed (Mux.err call.id (-32003) "Busy or duplicate request ID" 503)
  let job := Job.mk t.gid call.id ep.resource.id 0 false
  if call.method == "subscriptions/listen" then
    let owners ← app.mux.owners.atomically do getThe (List Mux.Ownership)
    let some plan := Mux.plan ctx owners time call | return .fixed (Mux.err call.id (-32602) "Invalid subscription")
    let job := {job with streams := max 1 plan.length}
    unless ← reserve app ep job do return busy
    try
      let mut feeds := []
      for (u,topics) in plan do
        try feeds := (← Mux.subscribe app.mux ctx call u topics) :: feeds
        catch _ => pure ()
      return .stream (pump app job ctx feeds.reverse)
    catch e =>
      release app job
      throw e
  unless ← reserve app ep job do return busy
  try
    let reply ← Mux.handle app.mux ctx call
    if ← stopped app job then return .fixed (Mux.err call.id (-32800) "Cancelled" 200)
    return .fixed reply
  finally release app job
end Gateway.Web
