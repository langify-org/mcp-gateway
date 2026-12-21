import Gateway.Web.Browser

namespace Gateway.Web
open Transport Lean

private def adminSession (rt : Runtime) (req : Input) :=
  req.cookie (cookieName rt.config.ui "admin")

private def loginPage (cfg : Config) :=
  page cfg.title (post (cfg.ui.path ++ "/login") "Sign in" (input "token" "password"))

private def login (rt : Runtime) (params : Fields) : IO Reply := do
  let b := rt.config.ui
  let session ← randomText
  let time ← now
  rt.logins.atomically do
    let st := (← getThe Auth.State).live time
    if st.failures.length ≥ 8 then return problem 429 "slow_down"
    unless (Auth.operator rt.auth st (field params "token") "").isSome do
      set {st with failures := time :: st.failures}
      return problem 401 "unauthorized"
    let digest := hmac rt.auth.boot session.toUTF8
    set {st with sessions := (digest,time+43200) :: st.sessions.take 31}
    return setCookie b "admin" session 43200 (redirect (b.path ++ "/"))

private def dashboard (rt : Runtime) (_proof : Auth.Operator) (asJson : Bool) : IO Reply := do
  let base := rt.config.ui.path
  let snapshot ← rt.vault.state.atomically do return (← getThe Vault.State).snapshot
  let count ← rt.logins.atomically do return (← getThe Auth.State).approved.length
  let providers := rt.vault.providers.map fun p =>
    (p.id.text, !(str (get (Vault.recordFor snapshot p) "grant") "access_token").isEmpty)
  if asJson then return json (obj [("pending",toJson count),
    ("credentials",obj (providers.map fun (name,active) => (name,.bool active)))])
  let mut html := "<h2>Approve client</h2>" ++
    post (base ++ "/approvals") "Approve" (input "code" ++ input "client_id" ++ input "endpoint") ++
    post (base ++ "/approvals/clear") s!"Clear approvals ({count})" ++ "<h2>Providers</h2>"
  for (name,active) in providers do
    html := html ++ "<h3>" ++ escape name ++ (if active then " · connected" else "") ++ "</h3>" ++
      post (base ++ "/auth/start/" ++ name) "Connect" ++
      post (base ++ "/auth/paste/" ++ name) "Submit callback URL" (input "url") ++
      post (base ++ "/auth/revoke/" ++ name) "Revoke"
  let reply := page rt.config.title (html ++ post (base ++ "/logout") "Log out")
  let policy := "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https:" ++
    (if rt.config.ui.secure then "" else " http:")
  return {reply with headers := ("content-security-policy",policy) :: reply.headers}

def admin (rt : Runtime) (req : Input) : IO Reply := do
  let b := rt.config.ui
  let path := req.path
  if req.method == "GET" && path == "/login" then return loginPage rt.config
  let some args := if req.method == "GET" then some req.query else req.post b
    | return problem 403 "invalid_request"
  if path == "/login" && req.method == "POST" then
    if req.header "origin" != b.origin then return problem 403 "invalid_origin"
    return ← login rt args
  let session := adminSession rt req
  let time ← now
  let proof ← rt.logins.atomically do
    let st := (← getThe Auth.State).live time
    if !req.bearer.isEmpty && st.failures.length ≥ 8 then return none
    let op := Auth.operator rt.auth st req.bearer (if req.bearer.isEmpty then session else "")
    if op.isNone && !req.bearer.isEmpty then set {st with failures := time :: st.failures}
    else set st
    return op
  let some op := proof | return (if req.method == "GET" && path == "/" then redirect (b.path ++ "/login") else problem 401 "unauthorized")
  if req.method == "GET" && (path == "/" || path == "/api/status") then
    return ← dashboard rt op (path == "/api/status")
  let home := redirect (b.path ++ "/")
  if req.method == "POST" then
    if path == "/logout" then
      let key := hmac rt.auth.boot session.toUTF8
      rt.logins.atomically do modify fun st => {st with sessions := st.sessions.filter (!same key ·.1)}
      return setCookie b "admin" "" 0 (redirect (b.path ++ "/login"))
    if path == "/approvals/clear" then
      rt.logins.atomically do modify fun st => {st with approved := []}
      return home
    if path == "/approvals" then
      return ← rt.logins.atomically do
        let some next := Auth.approve op rt.auth (← getThe Auth.State) time args
          | return problem 400 "invalid_approval"
        set next
        return home
  let ["",group,action,name] := path.splitOn "/" | return problem 404 "not_found"
  let some p := rt.vault.providers.find? (·.id.text == name) | return problem 404 "not_found"
  if req.method == "POST" && group == "auth" && action == "revoke" then
    Vault.revoke rt.vault op p
    return home
  if session.isEmpty || !req.bearer.isEmpty then return problem 403 "browser_required"
  match req.method,group,action with
  | "POST","auth","start" => return redirect (← Vault.start rt.vault op p session)
  | "POST","auth","paste" =>
    let some (url,q) := split (field args "url") "?" | return problem 400 "invalid_callback"
    let some fields := parseForm q | return problem 400 "invalid_callback"
    if url != p.config.callback then return problem 400 "invalid_callback"
    Vault.finish rt.vault op p session fields
    return home
  | "GET","auth","callback" | "GET","oauth","callback" =>
    Vault.finish rt.vault op p session args
    return home
  | _,_,_ => return problem 404 "not_found"

end Gateway.Web
