import Gateway.Vault.Spec
import Gateway.Transport.System

namespace Gateway.Vault
open Transport Lean

/-! The OBV1 binding serializes the *declared* options separately from their
effective values. The order and tags match token-vault's CanonicalHasher. -/
namespace Binding
private def be (n width : Nat) := ByteArray.mk <| (Array.range width).map fun i =>
  (n >>> (8 * (width - 1 - i))).toUInt8

private def raw (s : String) := be s.utf8ByteSize 8 ++ s.toUTF8
private def tag (n : UInt8) := ByteArray.mk #[n]
private def text (s : String) := tag 0x13 ++ raw s
private def opt (s : String) := if s.isEmpty then tag 0x15 else tag 0x16 ++ text s
private def seq (xs : List ByteArray) := (xs.foldl (fun b v => b.push 0xfe ++ v) ByteArray.empty).push 0xff

-- The Rust URL formatter prints a slash for an empty path.
private def urlOpt (s : String) :=
  match Base.parse s with
  | some b => opt (if b.path.isEmpty then b.origin ++ "/" else s)
  | none => opt s

def digest (id : CredentialId) (c : OAuth) : ByteArray :=
  let pairs := c.extra.mergeSort (fun x y => x.1 ≤ y.1)
  let params := tag 0x20 ++ seq (pairs.map fun (k,v) => (text k).push 0xfd ++ text v)
  let common := tag 0x21 ++ raw "OAuthCommon" ++ seq (
    [("auth_url",urlOpt c.authorize),("token_url",urlOpt c.token),("revocation_url",urlOpt c.revoke),
     ("registration_url",urlOpt c.register),("auth_server",urlOpt c.issuer),("resource",urlOpt c.resource),
     ("scopes",tag 0x1c ++ seq (c.scopes.map text)),("redirect_uri",urlOpt c.declaredCallback),
     ("extra_auth_params",params)].map fun (k,v) => raw k ++ v)
  let auth := if c.dynamic then [] else [(tag 1).push (if c.secretFile.isSome then 1 else 0)]
  let args := [text id.text,text c.client] ++ auth ++ [common,text c.callback]
  sha256 (raw "oauth-broker/binding/v2" ++ tag 0x1f ++ raw "Input" ++
    be (if c.dynamic then 2 else 1) 4 ++ raw (if c.dynamic then "OAuthDcr" else "OAuthStatic") ++
    be args.length 8 ++ seq args)
end Binding

def byteJson (b : ByteArray) := toJson (b.data.map UInt8.toNat)

private def parseHex (s : String) : Option ByteArray := do
  guard (s.length == 64)
  let mut out := ByteArray.empty
  let mut high := none
  for ch in s.toLower.toList do
    let some n := "0123456789abcdef".toList.idxOf? ch | none
    match high with
    | none => high := some n
    | some a => out := out.push (a*16+n).toUInt8; high := none
  return out

def parseKey (raw : ByteArray) : Option ByteArray := do
  if raw.size == 32 then return raw
  let s := ((← String.fromUTF8? raw).dropEndWhile (fun c => c == '\r' || c == '\n')).toString
  let base := ((s.replace "+" "-").replace "/" "_").dropEndWhile (· == '=')
  let key ← parseHex s <|> decode64 base.toString
  guard (key.size == 32)
  return key

structure Storage where
  dir : String
  key : ByteArray

private def magic := "OBV1".toUTF8
private def aad := "oauth-broker/vault/v2".toUTF8

def Storage.save (s : Storage) (snapshot : Json) : IO Unit := do
  let nonce ← randomBytes 24
  let cipher ← encrypt s.key nonce aad snapshot.compress.toUTF8
  if cipher.size + 28 > 16777216 then throw (IO.userError "vault size exceeded")
  savePrivate s.dir (magic ++ nonce ++ cipher)

def Storage.load (s : Storage) (create : Bool) : IO Json := do
  let file := System.FilePath.mk s.dir / "state.sealed"
  if create then
    lockDirectory s.dir
  unless ← file.pathExists do
    let empty := obj [("version",toJson 2),("session_key",byteJson (← randomBytes)),
      ("session_epoch",toJson 0),("records",obj [])]
    if create then s.save empty
    return empty
  let wire ← readPrivate file.toString
  unless wire.size ≥ 44 && wire.extract 0 4 == magic do throw (IO.userError "invalid vault")
  let plain ← decrypt s.key (wire.extract 4 28) aad (wire.extract 28 wire.size)
  let some text := String.fromUTF8? plain | throw (IO.userError "invalid vault text")
  let .ok j := Json.parse text | throw (IO.userError "invalid vault JSON")
  unless get j "version" == toJson 2 && (get j "records").getObj?.isOk &&
    ((get j "session_key").getArr?.toOption.any (·.size == 32)) &&
    (get j "session_epoch").getNat?.isOk do throw (IO.userError "unsupported vault snapshot")
  return j

end Gateway.Vault
