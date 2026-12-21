import Gateway.Auth.Grant

namespace Gateway.Auth
open Transport Lean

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
  fid : String
  nonceHash : String
  expires : Nat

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

private def alphabet := "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toList.toArray

private def normalize (s : String) : Option String := do
  let letters := (s.toUpper.toList.filter (fun c => !c.isWhitespace && c != '-')).map fun c =>
    match c with | 'O' => '0' | 'L' | 'I' => '1' | x => x
  guard (letters.length == 10 && letters.all alphabet.contains)
  return String.ofList letters

def approve (_ : Operator) (s : Server) (st : State) (time : Nat) (f : Fields) : Option State := do
  let a : Approval := ⟨← normalize (field f "code"), field f "client_id", field f "endpoint", time + 120⟩
  guard (st.approved.length < 16)
  let c ← s.clients.find? (·.id.text == a.client)
  guard (s.resources.any fun r => r.id.text == a.endpoint && r.members.contains c.id)
  return { st with approved := a :: st.approved }

def validClient (s : Server) (f : Fields) : Option (Client String) := do
  let c ← s.clients.find? (·.id.text == field f "client_id")
  let dest ← Redirect.parse (field f "redirect_uri")
  guard (c.redirects.any (·.accepts dest))
  return c

def beginLogin (s : Server) (f : Fields) (time : Nat) (fid nonce : String) : Option Login := do
  let c ← validClient s f
  let [r] := s.resources.filter (fun r => r.members.contains c.id &&
    ((field f "resource").isEmpty || r.url == field f "resource")) | none
  let challenge := field f "code_challenge"
  guard (field f "response_type" == "code" && field f "code_challenge_method" == "S256")
  guard ((← decode64 challenge).size == 32)
  let bounded := fun (x : String) n => x.utf8ByteSize ≤ n && x.toList.all (fun c => c.toNat ≥ 32 && c.toNat != 127)
  guard (bounded (field f "state") 1024 && bounded (field f "scope") 512)
  return ⟨c.id.text, r.id.text, field f "redirect_uri", challenge, field f "state", fid, b64 (sha256 nonce.toUTF8), time + s.lifetime.login⟩

private def flowKey (master : ByteArray) := derive master "mcpgw/v2/tv-flow"

def flowToken (s : Server) (l : Login) :=
  let payload := obj ([("fid",.str l.fid),("cid",.str l.client),("ep",.str l.endpoint),
    ("redir",.str l.redirect),("chal",.str l.challenge),("exp",toJson l.expires),
    ("nonce_hash",.str l.nonceHash)] ++ if l.state.isEmpty then [] else [("state",.str l.state)])
  let input := "mg_flow_v1." ++ b64 payload.compress.toUTF8
  input ++ "." ++ b64 (hmac (flowKey s.keys.active) input.toUTF8)

private def codeFor (key : ByteArray) (wire nonce : String) : String :=
  let mac := hmac key ("mcpgw/v2/user-code\x00" ++ wire ++ "\x00" ++ nonce).toUTF8
  let word := (mac.data.extract 0 8).foldl (fun (n : Nat) b => n * 256 + b.toNat) 0
  String.ofList <| (List.range 10).map fun i => alphabet[(word >>> (59 - i*5)) % 32]!

/-- Only a valid flow signature together with the matching HttpOnly cookie
can be presented to the poll and redemption logic. -/
structure BrowserLogin where
  private mk ::
  login : Login
  code : String

def resume (s : Server) (wire : String) (readCookie : String → String) (time : Nat) : Option BrowserLogin := do
  guard (wire.utf8ByteSize ≤ 8192)
  let ["mg_flow_v1",p,mac] := wire.splitOn "." | none
  let sig ← decode64 mac
  let key ← (s.keys.active :: s.keys.previous.toList).map flowKey |>.find? fun k =>
    same sig (hmac k ("mg_flow_v1." ++ p).toUTF8)
  let j ← (Json.parse (← String.fromUTF8? (← decode64 p))).toOption
  let exp ← (get j "exp").getNat?.toOption
  let fid := str j "fid"
  guard (time < exp && fid.length == 32 && fid.toList.all (fun c => c.isDigit || ('a' ≤ c && c ≤ 'f')))
  let nonce := readCookie fid
  guard (!nonce.isEmpty && same (sha256 nonce.toUTF8) (← decode64 (str j "nonce_hash")))
  let l : Login := ⟨str j "cid",str j "ep",str j "redir",str j "chal",str j "state",fid,str j "nonce_hash",exp⟩
  let client ← s.clients.find? (·.id.text == l.client)
  let dest ← Redirect.parse l.redirect
  guard (client.redirects.any (·.accepts dest))
  guard (s.resources.any fun r => r.id.text == l.endpoint && r.members.contains client.id)
  return ⟨l,codeFor key wire nonce⟩

def matchesLogin (l : BrowserLogin) (a : Approval) :=
  a.client == l.login.client && a.endpoint == l.login.endpoint && secureEq a.code l.code

def redeem (s : Server) (st : State) (l : BrowserLogin) (time : Nat) (code : String) : Option State := do
  guard (st.tickets.length < 32 && time < l.login.expires && st.approved.any (matchesLogin l))
  let t : Ticket := ⟨hmac s.boot ("ticket/" ++ code).toUTF8, l.login, time + 60⟩
  return { st with approved := st.approved.filter (!matchesLogin l ·), tickets := t :: st.tickets }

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
