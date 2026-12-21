import Gateway.Transport.Http
import Gateway.Transport.System

namespace Gateway.Vault
open Transport Lean

private def response (s : String) : Option Reply := do
  let (top,body) ← split s "\r\n\r\n"
  let status :: lines := top.splitOn "\r\n" | none
  let code ← (← (status.splitOn " ")[1]?).toNat?
  let mut headers := []
  for line in lines do
    let (key,value) ← split line ":"
    headers := (key.toLower,value.trimAscii.toString) :: headers
  guard (200 ≤ code && code < 600)
  return ⟨code,headers,body⟩

private def prepare (url method : String) (headers : Fields) (timeout : Nat) : IO String := do
  unless httpUrl url && ["GET","POST","DELETE"].contains method && timeout > 0 &&
    headers.all (fun (k,v) => headerOK k v) && (headers.map (·.1.toLower)).Nodup do
    throw (IO.userError "invalid outbound request")
  return String.intercalate "\n" (headers.map fun (k,v) => k ++ ": " ++ v)

def stream (url : String) (headers : Fields) (body : String) (timeout connectTimeout : Nat) : IO Reader := do
  let hs ← prepare url "POST" headers timeout
  connect url "POST" hs body timeout.toUInt32 connectTimeout.toUInt32

def request (url method : String) (headers : Fields := []) (body := "") (timeout := 30)
    (connectTimeout := 10) (headerTimeout := 30) (cancelled : IO Bool := pure false)
    (observe : Observer := fun _ => pure false) : IO Reply := do
  let hs ← prepare url method headers timeout
  let bytes ← exchange url method hs body timeout.toUInt32 connectTimeout headerTimeout cancelled observe
  let some reply := String.fromUTF8? bytes >>= response | throw (IO.userError "invalid upstream HTTP response")
  return reply

def requestJson (url : String) (post : Option (String × String) := none) : IO Json := do
  let r ← match post with
    | none => request url "GET" [("Accept","application/json")]
    | some (media,body) => request url "POST" [("Accept","application/json"),("Content-Type",media)] body
  unless r.status == 200 || r.status == 201 do throw (IO.userError "OAuth endpoint rejected request")
  let .ok j := Json.parse r.body | throw (IO.userError "bad OAuth response")
  return j
end Gateway.Vault
