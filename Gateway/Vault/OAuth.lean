import Gateway.Vault.Http
import Gateway.Vault.Storage

namespace Gateway.Vault
open Transport Lean

structure Provider where
  id : CredentialId
  config : OAuth
  secret : Option String

structure Flow where
  state : String
  browser : ByteArray
  verifier : String
  expires : Nat
  record : Json

structure State where
  snapshot : Json
  pending : List (CredentialId × Flow) := []

structure Runtime (Proof : Type) where
  storage : Storage
  state : Std.Mutex State
  fixed : List (CredentialId × (String × String))
  providers : List Provider
  margin : Nat
  ttl : Nat

private def ensure (value : Bool) (msg := "invalid upstream OAuth response") : IO Unit :=
  unless value do throw (IO.userError msg)

private def endpoint (record : Json) (name : String) := str (get record "endpoints") (name ++ "_endpoint")
private def clientId (p : Provider) (record : Json) :=
  if p.config.dynamic then str (get record "registration") "client_id" else p.config.client

private def metadata (c : OAuth) : IO Json := do
  if c.issuer.isEmpty then
    return obj [("issuer",.null), ("authorization_endpoint",.str c.authorize),
      ("token_endpoint",.str c.token),("iss_param_supported",.bool false),
      ("registration_endpoint",if c.register.isEmpty then .null else .str c.register),
      ("revocation_endpoint",if c.revoke.isEmpty then .null else .str c.revoke)]
  let some base := Base.parse c.issuer | throw (IO.userError "bad issuer")
  let j ← requestJson (base.origin ++ "/.well-known/oauth-authorization-server" ++ base.path)
  ensure (str j "issuer" == c.issuer)
  for k in ["authorization_endpoint","token_endpoint","registration_endpoint","revocation_endpoint"] do
    if ["authorization_endpoint","token_endpoint"].contains k || !(get j k).isNull then
      ensure (httpUrl (str j k) && (!(base.secure) || (str j k).startsWith "https://"))
  return obj [("issuer", .str c.issuer),("authorization_endpoint",get j "authorization_endpoint"),
    ("token_endpoint",get j "token_endpoint"),("registration_endpoint",get j "registration_endpoint"),
    ("revocation_endpoint",get j "revocation_endpoint"),
    ("iss_param_supported",.bool (get j "authorization_response_iss_parameter_supported" == .bool true))]

def recordFor (snapshot : Json) (p : Provider) : Json :=
  let record := get (get snapshot "records") p.id.text
  if get record "binding_hash" == byteJson (Binding.digest p.id p.config) then record else .null

private def initial (p : Provider) : IO Json := do
  let c := p.config
  let endpoints ← metadata c
  let mut reg := Json.null
  if c.dynamic then
    let body := obj [("client_name",.str c.client), ("redirect_uris",toJson [c.callback]),
      ("grant_types",toJson ["authorization_code","refresh_token"]),("response_types",toJson ["code"]),
      ("token_endpoint_auth_method",.str "none")]
    let j ← requestJson (str endpoints "registration_endpoint") (some ("application/json",body.compress))
    ensure (!(str j "client_id").isEmpty && (get j "client_secret").isNull)
    reg := obj [("client_id",get j "client_id"),("redirect_uri",.str c.callback)]
  return obj [("binding_hash",byteJson (Binding.digest p.id c)),("registration",reg),
    ("endpoints",endpoints),("grant",.null)]

private def optional (k v : String) : Fields := if v.isEmpty then [] else [(k,v)]

private def authenticate (p : Provider) (r : Json) : Fields :=
  [("client_id",clientId p r)] ++ optional "client_secret" (p.secret.getD "")

private def commit (store : Storage) (s : State) (id : CredentialId) (record : Json) : IO State := do
  let records := get s.snapshot "records"
  let next := if record.isNull then remove records id.text else put records id.text record
  let snapshot := put s.snapshot "records" next
  store.save snapshot
  return {s with snapshot, pending := s.pending.filter (·.1 != id)}

def start (rt : Runtime π) (_ : π) (p : Provider) (session : String) : IO String := do
  let c := p.config
  let state ← randomText
  let verifier ← randomText
  let record ← rt.state.atomically do
    let s ← getThe State
    let old := recordFor s.snapshot p
    let record ← if old.isNull then initial p else pure old
    let flow := Flow.mk state (sha256 session.toUTF8) verifier ((← now) + rt.ttl) record
    set {s with pending := (p.id,flow) :: s.pending.filter (·.1 != p.id)}
    pure record
  return withQuery (endpoint record "authorization") <|
    [("client_id",clientId p record),("redirect_uri",c.callback),("response_type","code"),("state",state),
      ("code_challenge_method","S256"), ("code_challenge",b64 (sha256 verifier.toUTF8))] ++
    optional "scope" (String.intercalate " " c.scopes) ++ optional "resource" c.resource ++ c.extra

private def grant (p : Provider) (record : Json) (args : Fields) (previous := "") : IO Json := do
  let body := form (args ++ authenticate p record ++ optional "resource" p.config.resource)
  let j ← requestJson (endpoint record "token") (some ("application/x-www-form-urlencoded",body))
  let atok := str j "access_token"
  let rtok := if (get j "refresh_token").isNull then previous else str j "refresh_token"
  ensure (!atok.isEmpty && ascii atok && (str j "token_type").toLower == "bearer")
  let expires := (get j "expires_in").getNat?.toOption
  ensure ((get j "expires_in").isNull || expires.any (· > 0))
  let time ← now
  return put record "grant" <| obj [("access_token",.str atok),
    ("refresh_token",if rtok.isEmpty then .null else .str rtok),
    ("lifetime_secs",toJson expires),("expires_at",toJson (expires.map (time + ·)))]

def finish (rt : Runtime π) (_ : π) (p : Provider) (session : String) (params : Fields) : IO Unit :=
  rt.state.atomically do
    let s ← getThe State
    let some f := s.pending.lookup p.id | throw (IO.userError "no pending login")
    let ep := get f.record "endpoints"
    ensure ((← now) < f.expires && secureEq f.state (field params "state") &&
      same f.browser (sha256 session.toUTF8) && !(field params "code").isEmpty)
    if get ep "iss_param_supported" == .bool true || (params.lookup "iss").isSome then
      ensure (!(str ep "issuer").isEmpty && field params "iss" == str ep "issuer")
    set {s with pending := s.pending.filter (·.1 != p.id)}
    let updated ← grant p f.record [("grant_type","authorization_code"),("code",field params "code"),
      ("redirect_uri",p.config.callback),("code_verifier",f.verifier)]
    set (← commit rt.storage s p.id updated)

def revoke (rt : Runtime π) (_ : π) (p : Provider) : IO Unit := rt.state.atomically do
  let s ← getThe State
  let old := recordFor s.snapshot p
  set (← commit rt.storage s p.id .null)
  let url := endpoint old "revocation"
  let tokens := get old "grant"
  if !url.isEmpty then
    for kind in ["refresh_token","access_token"] do
      let token := str tokens kind
      unless token.isEmpty do
        let r ← request url "POST" [("Content-Type","application/x-www-form-urlencoded")]
          (form (("token",token)::authenticate p old))
        ensure (r.status == 200) "remote revocation failed"

private def lease (rt : Runtime π) (p : Provider) (rejected : Option String) : IO String :=
  rt.state.atomically do
    let s ← getThe State
    let record := recordFor s.snapshot p
    let g := get record "grant"
    let access := str g "access_token"
    let time ← now
    let expiry := (get g "expires_at").getNat?.toOption
    let lifetime := ((get g "lifetime_secs").getNat?.toOption.getD 0)
    let margin := min rt.margin (lifetime / 2)
    let refresh := str g "refresh_token"
    if !access.isEmpty && rejected != some access &&
      expiry.all (fun t => time + (if refresh.isEmpty then 0 else margin) < t) then return access
    ensure (!refresh.isEmpty) "upstream login required"
    let updated ← grant p record [("grant_type","refresh_token"),("refresh_token",refresh)] refresh
    set (← commit rt.storage s p.id updated)
    return str (get updated "grant") "access_token"

def send (rt : Runtime π) (u : Upstream) (method : String) (headers : Fields) (body : String) (cancelled : IO Bool)
    (observer : IO Observer) : IO Reply := do
  let run := fun extra => do
    if ← cancelled then throw (IO.userError "request cancelled")
    request u.url method (extra ++ headers ++ u.headers) body u.timeout
      u.connectTimeout u.headerTimeout cancelled (← observer)
  let some id := u.credential | return ← run []
  if let some fixed := rt.fixed.lookup id then return ← run [fixed]
  let some p := rt.providers.find? (·.id == id) | throw (IO.userError "no credential")
  let auth := fun t => run [("Authorization","Bearer " ++ t)]
  let access ← lease rt p none
  let reply ← auth access
  if reply.status == 401 then auth (← lease rt p (some access)) else return reply

def subscribe (rt : Runtime π) (u : Upstream) (headers : Fields) (body : String) (ttl : Nat) : IO Reader := do
  let run := fun extra => stream u.url (extra ++ headers ++ u.headers) body ttl u.connectTimeout
  let some id := u.credential | return ← run []
  if let some fixed := rt.fixed.lookup id then return ← run [fixed]
  let some p := rt.providers.find? (·.id == id) | throw (IO.userError "no credential")
  run [("Authorization","Bearer " ++ (← lease rt p none))]

end Gateway.Vault
