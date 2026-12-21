import Std

/-! Small native boundary. Protocol decisions and key separation live in Lean. -/
namespace Gateway.Transport

@[extern "gw_init"] opaque initializeRuntime : IO Unit
@[extern "gw_random"] private opaque randomImpl : UInt16 → IO ByteArray
@[extern "gw_hash"] opaque sha256 : @& ByteArray → ByteArray
@[extern "gw_hmac"] opaque hmac : @& ByteArray → @& ByteArray → ByteArray
@[extern "gw_derive"] opaque derive : @& ByteArray → @& String → ByteArray
@[extern "gw_equal"] opaque same : @& ByteArray → @& ByteArray → Bool
@[extern "gw_encode"] opaque encode64 : @& ByteArray → Bool → String
@[extern "gw_decode"] private opaque decode : @& String → Bool → ByteArray
@[extern "gw_secret"] opaque readPrivate : @& String → IO ByteArray
@[extern "gw_seal"] opaque encrypt : @& ByteArray → @& ByteArray → @& ByteArray → @& ByteArray → IO ByteArray
@[extern "gw_open"] opaque decrypt : @& ByteArray → @& ByteArray → @& ByteArray → @& ByteArray → IO ByteArray
@[extern "gw_lock"] opaque lockDirectory : @& String → IO Unit
@[extern "gw_save"] opaque savePrivate : @& String → @& ByteArray → IO Unit

def randomBytes (n : UInt16 := 32) := randomImpl n
def b64 (bytes : ByteArray) := encode64 bytes true
def randomText (n : UInt16 := 32) : IO String := return b64 (← randomBytes n)

def decode64 (s : String) (url := true) : Option ByteArray :=
  let b := decode s url
  if encode64 b url == s then some b else none

def secureEq (x y : String) : Bool := same (sha256 x.toUTF8) (sha256 y.toUTF8)

def now : IO Nat := return (← Std.Time.Timestamp.now).toSecondsSinceUnixEpoch.val.toNat

private opaque Transfer : NonemptyType
@[extern "gw_begin"] private opaque beginRequest :
  @& String → @& String → @& String → @& String → UInt32 → UInt32 → IO Transfer.type
@[extern "gw_next"] private opaque pollRequest : @& Transfer.type → UInt32 → IO (Option ByteArray)

abbrev Reader := UInt32 → IO (Option ByteArray)

def connect (url method headers body : String) (timeout connectTimeout : UInt32) : IO Reader := do
  let request ← Std.Mutex.new (← beginRequest url method headers body timeout connectTimeout)
  return fun ms => request.atomically do pollRequest (← getThe Transfer.type) ms

abbrev Observer := ByteArray → IO Bool

def exchange (url method headers body : String) (timeout : UInt32)
    (connectTimeout := 10) (headerTimeout := 30) (cancelled : IO Bool := pure false)
    (observe : Observer := fun _ => pure false) : IO ByteArray := do
  let start ← IO.monoMsNow
  let read ← connect url method headers body timeout connectTimeout.toUInt32
  let mut eol := 0
  let mut data := ByteArray.empty
  while true do
    if ← cancelled then throw (IO.userError "request cancelled")
    if eol < 4 && (← IO.monoMsNow) - start ≥ headerTimeout * 1000 then throw (IO.userError "header timeout")
    let some chunk ← read 100 | break
    if data.size + chunk.size > 8388608 then throw (IO.userError "response too large")
    data := data ++ chunk
    if !chunk.isEmpty && (← observe chunk) then break
    if eol < 4 then
      for b in chunk do
        eol := if b == 13 then (if eol == 2 then 3 else 1)
          else if b == 10 && (eol == 1 || eol == 3) then eol + 1 else 0
        if eol == 4 then break
      if eol < 4 && data.size ≥ 65536 then throw (IO.userError "header limit")
  return data

end Gateway.Transport
