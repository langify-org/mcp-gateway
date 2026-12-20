import Std

/-! Small native boundary. Protocol decisions and key separation live in Lean. -/
namespace Weblib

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
@[extern "gw_http"] opaque exchange : @& String → @& String → @& String → @& String → UInt32 → IO ByteArray

def randomBytes (n : UInt16 := 32) := randomImpl n
def b64 (bytes : ByteArray) := encode64 bytes true
def randomText (n : UInt16 := 32) : IO String := return b64 (← randomBytes n)

def decode64 (s : String) (url := true) : Option ByteArray :=
  let b := decode s url
  if encode64 b url == s then some b else none

def secureEq (x y : String) : Bool := same (sha256 x.toUTF8) (sha256 y.toUTF8)

def now : IO Nat := return (← Std.Time.Timestamp.now).toSecondsSinceUnixEpoch.val.toNat
end Weblib
