import Gateway.Config
import Gateway.Vault.OAuth

namespace Gateway
open Transport

structure Runtime where
  config : Config
  auth : Auth.Server
  logins : Std.Mutex Auth.State
  vault : Vault.Runtime Auth.Operator

private def secret (path : String) : IO ByteArray := do
  let dir ← IO.getEnv "CREDENTIALS_DIRECTORY"
  let filename := ((System.FilePath.mk (dir.getD ".")) / path).toString
  let b ← readPrivate (if path.startsWith "/" then path else filename)
  if b.size > 65536 then throw (IO.userError "secret too large")
  return b

private def trimmed (b : ByteArray) : ByteArray :=
  match String.fromUTF8? b with
  | none => b
  | some s => (s.dropEndWhile (fun c => c == '\n' || c == '\r')).toString.toUTF8

private def key (p : String) (minLen := 32) : IO ByteArray := do
  let b := trimmed (← secret p)
  if b.size < minLen then throw (IO.userError s!"secret must contain at least {minLen} bytes")
  return b

private def text (p : String) (minLen := 1) : IO String := do
  let some s := String.fromUTF8? (← key p minLen) | throw (IO.userError "expected UTF-8 secret")
  return s

private def header (name pre path : String) : IO (String × String) := do
  let value := pre ++ (← text path)
  unless headerOK name value do throw (IO.userError "invalid header value")
  return (name,value)

def load (cfg : Config) (serve : Bool) : IO Runtime := do
  let some vaultKey := Vault.parseKey (← secret cfg.vaultKey) | throw (IO.userError "invalid vault key")
  let storage := Vault.Storage.mk cfg.dir vaultKey
  let signing ← key cfg.signing
  let previous ← cfg.previous.mapM (key ·)
  let operatorToken ← text cfg.operatorFile 32
  let clients ← cfg.clients.mapM fun c => do return {c with secret := ← text c.secret 32}
  let keys := [signing,vaultKey,operatorToken.toUTF8] ++ previous.toList ++ clients.map (·.secret.toUTF8)
  unless (keys.map (b64 ∘ sha256)).eraseDups.length == keys.length do
    throw (IO.userError "secret material reused across roles")
  let auth : Auth.Server := ⟨cfg.mcp.url,cfg.lifetime,clients,cfg.endpoints.map (·.resource),
    ⟨signing,previous⟩,sha256 operatorToken.toUTF8,← randomBytes⟩
  let mut fixed := []
  let mut providers := []
  for (id,c) in cfg.credentials do
    match c with
    | .fixed path name pre => fixed := (id,← header name pre path) :: fixed
    | .oauth config => providers := Vault.Provider.mk id config (← config.secretFile.mapM (text ·)) :: providers
  let upstreams ← cfg.upstreams.mapM fun u => do
    let extra ← u.files.mapM fun (name,path) => header name "" path
    return {u with headers := u.headers ++ extra}
  let snapshot ← storage.load serve
  for p in providers do
    unless (get (get snapshot "records") p.id.text).isNull || !(Vault.recordFor snapshot p).isNull do
      throw (IO.userError s!"vault binding mismatch for {p.id.text}")
  let vault : Vault.Runtime Auth.Operator := {
    storage, fixed, providers, state := ← Std.Mutex.new {snapshot}, margin := cfg.margin, ttl := cfg.flowTtl }
  return ⟨{cfg with upstreams},auth,← Std.Mutex.new {},vault⟩

end Gateway
