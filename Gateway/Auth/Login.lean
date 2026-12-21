import Gateway.Auth.Grant

namespace Gateway.Auth
open Weblib Lean

structure Server where
  issuer : String
  lifetime : Lifetime
  clients : List (Client String)
  resources : List Resource
  keys : Keys
  operatorHash : ByteArray
  boot : ByteArray

structure Login where
  client : String
  endpoint : String
  redirect : String
  challenge : String
  state : String
  nonce : String
  expires : Nat
  deriving ToJson, FromJson

structure Approval where
  code : String
  client : String
  endpoint : String
  expires : Nat

structure Ticket where
  digest : ByteArray
  login : Login
  expires : Nat

structure State where
  approved : List Approval := []
  tickets : List Ticket := []
  sessions : List (ByteArray × Nat) := []
  failures : List Nat := []

def State.live (st : State) (time : Nat) : State :=
  { approved := st.approved.filter (time < ·.expires)
    tickets := st.tickets.filter (time < ·.expires)
    sessions := st.sessions.filter (time < ·.2)
    failures := st.failures.filter (time < · + 60) }

structure Operator where
  private mk ::
  authenticated : Unit

def operator (s : Server) (st : State) (token session : String) : Option Operator :=
  if (!token.isEmpty && same (sha256 token.toUTF8) s.operatorHash) ||
      (!session.isEmpty && st.sessions.any (fun p => same p.1 (hmac s.boot session.toUTF8)))
  then some ⟨()⟩ else none

def approve (_ : Operator) (s : Server) (st : State) (time : Nat) (f : Fields) : Option State := do
  let a : Approval := ⟨field f "code", field f "client_id", field f "endpoint", time + s.lifetime.login⟩
  guard (a.code.length == 10 && st.approved.length < 16)
  let c ← s.clients.find? (·.id.text == a.client)
  guard (s.resources.any fun r => r.id.text == a.endpoint && r.members.contains c.id)
  return { st with approved := a :: st.approved }

def beginLogin (s : Server) (f : Fields) (time : Nat) (nonce : String) : Option Login := do
  let c ← s.clients.find? (·.id.text == field f "client_id")
  guard (c.redirects.contains (field f "redirect_uri"))
  let [r] := s.resources.filter (fun r => r.members.contains c.id &&
    ((field f "resource").isEmpty || r.url == field f "resource")) | none
  let challenge := field f "code_challenge"
  guard (field f "response_type" == "code" && field f "code_challenge_method" == "S256")
  guard ((← decode64 challenge).size == 32)
  let bounded := fun (x : String) n => x.utf8ByteSize ≤ n && x.toList.all (fun c => c.toNat ≥ 32 && c.toNat != 127)
  guard (bounded (field f "state") 1024 && bounded (field f "scope") 512)
  return ⟨c.id.text, r.id.text, field f "redirect_uri", challenge, field f "state", nonce, time + s.lifetime.login⟩

def cookie (s : Server) (l : Login) :=
  let p := b64 (toJson l).compress.toUTF8
  p ++ "." ++ b64 (hmac s.boot ("flow/" ++ p).toUTF8)

def resume (s : Server) (wire : String) (time : Nat) : Option Login := do
  let [p,mac] := wire.splitOn "." | none
  guard (same (hmac s.boot ("flow/" ++ p).toUTF8) (← decode64 mac))
  let l : Login ← (fromJson? (← (Json.parse (← String.fromUTF8? (← decode64 p))).toOption)).toOption
  guard (time < l.expires)
  return l

def userCode (s : Server) (l : Login) :=
  ((b64 (hmac s.boot ("display/" ++ l.nonce).toUTF8)).take 10).toString

def matchesLogin (s : Server) (l : Login) (a : Approval) :=
  a.client == l.client && a.endpoint == l.endpoint && secureEq a.code (userCode s l)

def redeem (s : Server) (st : State) (l : Login) (time : Nat) (code : String) : Option State := do
  guard (st.tickets.length < 32 && time < l.expires && st.approved.any (matchesLogin s l))
  let t : Ticket := ⟨hmac s.boot ("ticket/" ++ code).toUTF8, l, time + 60⟩
  return { st with approved := st.approved.filter (!matchesLogin s l ·), tickets := t :: st.tickets }

def burn (tickets : List Ticket) (key : ByteArray) :=
  tickets.filter fun t => !(same t.digest key)

theorem singleUse (ts : List Ticket) (key : ByteArray) :
    ∀ t ∈ burn ts key, same t.digest key = false := by
  simp [burn]

def authenticate (s : Server) (header : String) (f : Fields) : Option (Client String) := do
  let (id,pw) ← if header.isEmpty then some (field f "client_id",field f "client_secret") else do
    guard (header.startsWith "Basic " && (f.lookup "client_secret").isNone)
    let pair ← String.fromUTF8? (← decode64 (header.drop 6).toString false)
    let (i,p) ← split pair ":"
    let fields ← parseForm ("id=" ++ i ++ "&pw=" ++ p)
    guard (fields.length == 2 && ((f.lookup "client_id").all (· == field fields "id")))
    pure (field fields "id", field fields "pw")
  let c ← s.clients.find? (·.id.text == id)
  guard (secureEq c.secret pw)
  return c

def hex (bytes : ByteArray) : String := Id.run do
  let digits := "0123456789abcdef".toList.toArray
  let mut out := ""
  for b in bytes do
    out := (out.push digits[b.toNat / 16]!).push digits[b.toNat % 16]!
  return out

private def exchangeTicket (s : Server) (c : Client String) (tickets : List Ticket)
    (key : ByteArray) (f : Fields) (time : Nat) (gid : String) : Option Claims := do
  let t ← tickets.find? (fun t => same t.digest key)
  let l := t.login
  guard (time < t.expires && l.client == c.id.text && l.redirect == field f "redirect_uri")
  let v := field f "code_verifier"
  guard (43 ≤ v.length && v.length ≤ 128 && v.toList.all fun x => x.isAlphanum || "-._~".contains x)
  guard (secureEq (b64 (sha256 v.toUTF8)) l.challenge)
  let r ← s.resources.find? (·.id.text == l.endpoint)
  guard (r.members.contains c.id)
  return ⟨l.client,l.endpoint,r.url,r.epoch c,gid,time,time,time⟩

def tokens (s : Server) (st : State) (c : Client String) (f : Fields) (time : Nat)
    (gid : String) : State × Option Json := Id.run do
  let key := hmac s.boot ("ticket/" ++ field f "code").toUTF8
  let isCode := field f "grant_type" == "authorization_code"
  let next := if isCode then { st with tickets := burn st.tickets key } else st
  let claims := if isCode then exchangeTicket s c st.tickets key f time gid
    else if field f "grant_type" == "refresh_token" then
      (validate s.keys .refresh (field f "refresh_token")).bind fun v =>
        s.resources.findSome? fun r => (v.enter r c time s.lifetime.absolute).map (·.claims)
    else none
  let some t := claims | return (next,none)
  unless (f.lookup "resource").all (· == t.aud) && (field f "scope").isEmpty do return (next,none)
  let atoken := reissue t time s.lifetime.access s.lifetime.absolute
  let rt := reissue t time s.lifetime.refresh s.lifetime.absolute
  return (next, some (obj [("access_token", .str (sign s.keys .access atoken)), ("token_type", .str "Bearer"),
    ("expires_in", toJson (atoken.exp - time)), ("refresh_token", .str (sign s.keys .refresh rt))]))

end Gateway.Auth
