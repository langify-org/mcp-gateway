import Lean.Data.Json

namespace Gateway.Transport
open Lean

structure EventStream where
  headers : List String := []
  ready : Option Bool := none
  line : ByteArray := .empty
  dataLines : List String := []
  size : Nat := 0

/-- A transport read may split a UTF-8 sequence or contain several SSE events.
Only decode complete lines. Stop inspecting the body of a non-SSE response. -/
def EventStream.feed (state : EventStream) (chunk : ByteArray) : IO (EventStream × Array Json) := do
  let mut s := state
  let mut out := #[]
  for b in chunk do
    if s.ready == some false then break
    if s.size ≥ 1048576 then throw (IO.userError "event too large")
    s := {s with size := s.size + 1}
    if b != 10 then
      s := {s with line := s.line.push b}
      continue
    let some text := String.fromUTF8? s.line | throw (IO.userError "invalid event encoding")
    let line := (text.dropEndWhile (· == '\r')).toString
    s := {s with line := .empty}
    if s.ready.isNone then
      if !line.isEmpty then
        s := {s with headers := line.toLower :: s.headers}
      else
        let isEventStream := s.headers.getLast?.any (fun h => h.startsWith "http/1.1 200 " || h.startsWith "http/1.0 200 ") &&
          s.headers.any (·.startsWith "content-type: text/event-stream")
        s := {s with ready := some isEventStream, size := 0}
    else if line.isEmpty then
      if !s.dataLines.isEmpty then
        let .ok j := Json.parse (String.intercalate "\n" s.dataLines.reverse) | throw (IO.userError "bad event")
        out := out.push j
      s := {s with dataLines := [],size := 0}
    else if line.startsWith "data:" then
      s := {s with dataLines := (line.drop 5).toString :: s.dataLines}
  return (s,out)
end Gateway.Transport
