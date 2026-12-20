import Gateway.Core
import Weblib.System
import Weblib.Http

namespace Gateway.Auth
open Weblib Lean

structure Client (α : Type) where
  id : ClientId
  secret : α
  redirects : List String
  epoch : Nat

structure Resource where
  id : EndpointName
  url : String
  members : List ClientId
  epochs : List (ClientId × Nat)

def Resource.epoch (r : Resource) (c : Client α) := max c.epoch ((r.epochs.lookup c.id).getD 0)

structure Lifetime where
  login : Nat := 300
  access : Nat := 3600
  refresh : Nat := 2592000
  absolute : Nat := 7776000

inductive Kind where | access | refresh

def Kind.tag : Kind → String
  | .access => "mg_at_v2"
  | .refresh => "mg_rt_v2"

def Kind.key (kind : Kind) (master : ByteArray) :=
  derive master ("mcpgw/v2/" ++ (match kind with | .access => "access" | .refresh => "refresh") ++ "-token")

structure Claims where
  cid : String
  ep : String
  aud : String
  gen : Nat
  gid : String
  iat : Nat
  orig_iat : Nat
  exp : Nat
  deriving ToJson, FromJson

/-- Local authorization policy, applied to both access and refresh tokens. -/
def Admits (r : Resource) (c : Client α) (time limit : Nat) (t : Claims) : Prop :=
  t.cid = c.id.text ∧ t.ep = r.id.text ∧ t.aud = r.url ∧ c.id ∈ r.members ∧
  r.epoch c ≤ t.gen ∧ t.orig_iat ≤ t.iat ∧ t.iat ≤ time ∧ time < t.exp ∧
  t.exp ≤ t.orig_iat + limit

instance (r : Resource) (c : Client α) (time limit : Nat) (t : Claims) :
    Decidable (Admits r c time limit t) := by unfold Admits; infer_instance

/-- A refresh never extends the lifetime measured from the original grant. -/
def reissue (t : Claims) (time duration limit : Nat) :=
  {t with iat := time, exp := min (time + duration) (t.orig_iat + limit)}

theorem refresh_bound (t : Claims) (time duration limit : Nat) :
    (reissue t time duration limit).exp ≤ t.orig_iat + limit :=
  Nat.min_le_right ..

theorem isolated {r s : Resource} {c : Client α} {time limit : Nat} {t : Claims}
    (h : Admits r c time limit t) (h' : Admits s c time limit t) :
    r.id = s.id ∧ r.url = s.url := by
  have eq := h.2.1.symm.trans h'.2.1
  exact ⟨Id.ext eq, h.2.2.1.symm.trans h'.2.2.1⟩

structure Keys where
  active : ByteArray
  previous : Option ByteArray

def sign (keys : Keys) (k : Kind) (t : Claims) :=
  let input := k.tag ++ "." ++ b64 (toJson t).compress.toUTF8
  input ++ "." ++ b64 (hmac (k.key keys.active) input.toUTF8)

private def verify (keys : Keys) (k : Kind) (token : String) : Option Claims := do
  guard (token.utf8ByteSize ≤ 4096)
  let [tag,payload,sig] := token.splitOn "." | none
  guard (tag == k.tag)
  let mac ← decode64 sig
  let check := fun key => same (hmac (k.key key) (tag ++ "." ++ payload).toUTF8) mac
  guard (check keys.active || keys.previous.any check)
  let j ← (Json.parse (← String.fromUTF8? (← decode64 payload))).toOption
  guard ((entries j).length == 8)
  let t : Claims ← (fromJson? j).toOption
  guard (t.gid.length == 32 && t.gid.toList.all fun c => c.isDigit || ('a' ≤ c && c ≤ 'f'))
  return t

structure Grant (k : Kind) (r : Resource) (c : Client α) (time limit : Nat) where
  private mk ::
  claims : Claims
  admitted : Admits r c time limit claims

def enter (keys : Keys) (k : Kind) (r : Resource) (c : Client α) (time limit : Nat)
    (token : String) : Option (Grant k r c time limit) := do
  let t ← verify keys k token
  if h : Admits r c time limit t then some ⟨t,h⟩ else none

end Gateway.Auth
