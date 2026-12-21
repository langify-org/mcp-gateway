import Gateway.Mux.Subscription

namespace Gateway.Mux
open Lean Weblib

/-- A stable connection earns a fresh burst budget, never a fresh lifetime budget. -/
structure Budget where
  burst : Nat := 5
  total : Nat := 20

def Budget.retry (b : Budget) (stable : Bool) : Option Budget :=
  match (if stable then 5 else b.burst), b.total with
  | left + 1, total + 1 => some ⟨left,total⟩
  | _,_ => none

theorem Budget.decreases {a b : Budget} {stable : Bool} (h : a.retry stable = some b) :
    b.total < a.total := by
  unfold retry at h
  split at h
  · cases h
    simp_all
  · contradiction

inductive Link where
  | connected (feed : Feed)
  | waiting (untilMs : Nat)
  | dialing (task : Task (Except IO.Error Feed))

structure Channel where
  upstream : UpstreamId
  contract : Topics
  since : Nat
  link : Link
  budget : Budget := {}

def Channel.establish (ms : Nat) (feed : Feed) : Option Channel := do
  return {upstream := feed.upstream, contract := ← feed.honored, since := ms, link := .connected feed}

private def Channel.retry (c : Channel) (ms : Nat) (stable := false) : Option Channel := do
  let budget ← c.budget.retry stable
  let delay := 500 * 2 ^ (4 - budget.burst)
  return {c with budget,link := .waiting (ms + delay)}

/-- During the outage the list or any subscribed document may have changed.
Send invalidations, never invent task outcomes. -/
private def Channel.invalidate (c : Channel) : Array Json := Id.run do
  let notice := fun method p => obj [("method",Json.str ("notifications/" ++ method)),
    ("jsonrpc",.str "2.0"), ("params",p)]
  let mut out := #[]
  for (key,name) in [("toolsListChanged","tools"),("promptsListChanged","prompts"),
      ("resourcesListChanged","resources")] do
    if c.contract.flags.contains key then out := out.push (notice (name ++ "/list_changed") (obj []))
  for uri in c.contract.uris do
    if h : uri ≠ "" then
      let full := qualify .uri ⟨c.upstream,uri,h⟩
      out := out.push (notice "resources/updated" (obj [("uri",.str full)]))
  return out

/-- Reconnect just the failed upstream, without blocking other channels. A new
connection can only deliver topics from the original acknowledgement. -/
def Channel.advance (c : Channel) (d : Driver) (ctx : Context) (call : Call) (ms : Nat) :
    IO (Option Channel × Array Json) := do
  match c.link with
  | .waiting deadline =>
    if ms < deadline then return (some c,#[])
    let t ← IO.asTask (subscribe d ctx call c.upstream c.contract) .dedicated
    return (some {c with link := .dialing t},#[])
  | .dialing task =>
    unless ← IO.hasFinished task do return (some c,#[])
    let .ok feed := task.get | return (c.retry ms,#[])
    return (some {c with since := ms,link := .connected feed},#[])
  | .connected f =>
    let lost := fun _ : Unit => (c.retry ms (f.honored.isSome && ms - c.since ≥ 60000),#[])
    if f.ended || (f.honored.isNone && ms - c.since > 10000) then return lost ()
    let (next,events) ← try f.step catch _ => return lost ()
    let live := some {c with link := .connected next}
    if f.honored.isNone then
      if let some accepted := next.honored then
        unless c.contract.flags.all accepted.flags.contains && c.contract.uris.all accepted.uris.contains &&
          c.contract.tasks.all accepted.tasks.contains do return lost ()
        return (live,c.invalidate ++ events)
    return (live,events)

end Gateway.Mux
