import Gateway.Runtime

namespace Gateway.Web
open Transport Lean

structure Input where
  method : String
  path : String
  query : Fields
  headers : Fields
  body : String

def Input.header (r : Input) := field r.headers

def Input.bearer (r : Input) :=
  let auth := r.header "authorization"
  if auth.startsWith "Bearer " then (auth.drop 7).toString else ""

def Input.cookie (r : Input) (name : String) :=
  let pairs := ((r.header "cookie").splitOn ";").filterMap (fun x => split x.trimAscii.toString "=")
  match pairs.filter (·.1 == name) with | [(_,v)] => v | _ => ""

def Input.post (r : Input) (base : Base) : Option Fields := do
  guard (r.method == "POST" && (r.header "content-type").startsWith "application/x-www-form-urlencoded")
  guard (r.header "origin" == base.origin || !(r.bearer.isEmpty))
  parseForm r.body

def escape (s : String) :=
  [("&","&amp;"),("<","&lt;"),(">","&gt;"),("\"","&quot;"),("'","&#39;")].foldl
    (fun acc (a,b) => acc.replace a b) s

def page (title content : String) : Reply :=
  ⟨200,[("content-type","text/html; charset=utf-8")],
   "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>" ++
   escape title ++ "</title><main><h1>" ++ escape title ++ "</h1>" ++ content ++ "</main></html>"⟩

def post (url label : String) (fields := "") :=
  "<form method=post action=\"" ++ escape url ++ "\">" ++ fields ++ "<button>" ++ escape label ++ "</button></form>"

def input (name : String) (kind := "text") :=
  "<label>" ++ escape name ++ " <input required autocomplete=off name=\"" ++ escape name ++
  "\" type=\"" ++ kind ++ "\"></label> "

def redirect (url : String) : Reply := ⟨303,[("location",url)],""⟩

def cookieName (b : Base) (name : String) := (if b.secure then "__Host-" else "") ++ "mcpgw_" ++ name

def setCookie (b : Base) (name value : String) (ttl : Nat) (reply : Reply) :=
  let cookie := cookieName b name ++ "=" ++ value ++ "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" ++
    toString ttl ++ (if b.secure then "; Secure" else "")
  {reply with headers := ("set-cookie",cookie) :: reply.headers}

def problem (status : Nat) (error : String) := json (obj [("error",.str error)]) status

def authMetadata (s : Auth.Server) := json (obj [
  ("issuer",.str s.issuer),("authorization_endpoint",.str (s.issuer ++ "/authorize")),
  ("token_endpoint",.str (s.issuer ++ "/token")),("response_types_supported",toJson ["code"]),
  ("token_endpoint_auth_methods_supported",toJson ["client_secret_basic","client_secret_post"]),
  ("grant_types_supported",toJson ["authorization_code","refresh_token"]),
  ("authorization_response_iss_parameter_supported",.bool true),
  ("code_challenge_methods_supported",toJson ["S256"])])

def resourceMetadata (s : Auth.Server) (ep : Endpoint) := json (obj [
  ("resource",.str ep.resource.url),("authorization_servers",toJson [s.issuer]),
  ("bearer_methods_supported",toJson ["header"]),("scopes_supported",toJson ([] : List String))])

def token (rt : Runtime) (req : Input) : IO Reply := do
  let s := rt.auth
  unless (req.header "content-type").startsWith "application/x-www-form-urlencoded" do
    return problem 415 "invalid_request"
  let some params := parseForm req.body | return problem 400 "invalid_request"
  let some c := Auth.authenticate s (req.header "authorization") params | return problem 401 "invalid_client"
  unless ["refresh_token","authorization_code"].contains (field params "grant_type") do
    return problem 400 "unsupported_grant_type"
  let time ← now
  let gid := Auth.hex (← randomBytes 16)
  rt.logins.atomically do
    let state := (← getThe Auth.State).live time
    let (next,result) := Auth.tokens s state c params time gid
    set next
    return (result.map (json ·)).getD (problem 400 "invalid_grant")

private def pollPage (b : Base) (wire : String) (flow : Auth.BrowserLogin) (approved : Bool) : Reply :=
  let l := flow.login
  let url := b.path ++ "/authorize/poll"
  let hidden := "<input type=hidden name=f value=\"" ++ escape wire ++ "\">"
  let action := fun verb => hidden ++ "<input type=hidden name=action value=" ++ verb ++ ">"
  let display := (flow.code.take 5).toString ++ "-" ++ (flow.code.drop 5).toString
  let status := if approved then "<p>Approved</p>" else
    "<p>Give the operator this code for the client and endpoint shown below.</p><code>" ++
    display ++ "</code><p><a href=\"" ++ escape (withQuery url [("f",wire)]) ++ "\">Check approval</a></p>"
  let html := page "Authorize MCP access" <| status ++ "<p>Client " ++ escape l.client ++ " · Endpoint " ++
    escape l.endpoint ++ "</p><p>Return to " ++ escape l.redirect ++ "</p>" ++
    post url "Continue" (action "continue") ++ post url "Cancel" (action "cancel")
  let destinations := if l.redirect.startsWith "http://" then "http: https:" else "https:"
  let policy := "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' " ++ destinations
  {html with headers := ("content-security-policy",policy) :: html.headers}

private def prune (b : Base) (req : Input) (r : Reply) :=
  let pre := cookieName b "flow."
  let old := ((req.header "cookie").splitOn ";").filterMap fun x => do
    let (name,_) ← split x.trimAscii.toString "="
    guard (name.startsWith pre)
    let fid := (name.drop pre.length).toString
    guard (fid.length == 32 && fid.toList.all (fun c => c.isDigit || ('a' ≤ c && c ≤ 'f')))
    return fid
  (old.reverse.drop 3).foldl (fun reply id => setCookie b ("flow." ++ id) "" 0 reply) r

def authorize (rt : Runtime) (req : Input) : IO Reply := do
  let s := rt.auth
  let time ← now
  let fid := Auth.hex (← randomBytes 16)
  let nonce ← randomText
  let some l := Auth.beginLogin s req.query time fid nonce | do
    let some _ := Auth.validClient s req.query | return problem 400 "invalid_request"
    let error := if field req.query "response_type" != "code" then "unsupported_response_type" else "invalid_request"
    let state := field req.query "state"
    let rest := if state.isEmpty || state.utf8ByteSize > 1024 || !ascii state then [] else [("state",state)]
    return redirect (withQuery (field req.query "redirect_uri") ([("iss",s.issuer),("error",error)] ++ rest))
  let b := rt.config.mcp
  let url := withQuery (b.path ++ "/authorize/poll") [("f",Auth.flowToken s l)]
  return prune b req (setCookie b ("flow." ++ l.fid) nonce s.lifetime.login (redirect url))

def poll (rt : Runtime) (req : Input) : IO Reply := do
  let b := rt.config.mcp
  let s := rt.auth
  let time ← now
  let some params := if req.method == "GET" then some req.query else req.post b
    | return problem 403 "invalid_origin"
  let wire := field params "f"
  let some flow := Auth.resume s wire (fun id => req.cookie (cookieName b ("flow." ++ id))) time
    | return problem 403 "invalid_flow"
  let l := flow.login
  if req.method == "GET" then
    let st ← rt.logins.atomically do getThe Auth.State
    return pollPage b wire flow ((st.live time).approved.any (Auth.matchesLogin flow))
  unless req.header "origin" == b.origin do return problem 403 "invalid_origin"
  let code ← randomText
  rt.logins.atomically do
    let st := (← getThe Auth.State).live time
    let args := [("iss",s.issuer)] ++ (if l.state.isEmpty then [] else [("state",l.state)])
    let finish := fun pair => setCookie b ("flow." ++ l.fid) "" 0 (redirect (withQuery l.redirect (pair::args)))
    if field params "action" == "cancel" then
      set {st with approved := st.approved.filter (!Auth.matchesLogin flow ·)}
      return finish ("error","access_denied")
    unless field params "action" == "continue" do return problem 400 "invalid_request"
    let some next := Auth.redeem s st flow time code | return problem 409 "authorization_pending"
    set next
    return finish ("code",code)

end Gateway.Web
