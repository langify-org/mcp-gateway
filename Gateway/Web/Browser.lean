import Gateway.Runtime

namespace Gateway.Web
open Weblib Lean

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

def cookieName (b : Base) (name : String) := (if b.secure then "__Host-" else "") ++ "mcpgw-" ++ name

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

private def pollPage (b : Base) (s : Auth.Server) (l : Auth.Login) (approved : Bool) : Reply :=
  let url := b.path ++ "/authorize/poll"
  let status := if approved then "<p>Approved</p>" else
    "<p>Give the operator this code for the client and endpoint shown below.</p><code>" ++
    Auth.userCode s l ++ "</code><p><a href=\"" ++ escape url ++ "\">Check approval</a></p>"
  page "Authorize MCP access" <| status ++ "<p>Client " ++ escape l.client ++ " · Endpoint " ++
    escape l.endpoint ++ "</p>" ++ post url "Continue" ++ post url "Cancel" "<input type=hidden name=cancel value=yes>"

def authorize (rt : Runtime) (req : Input) : IO Reply := do
  let s := rt.auth
  let time ← now
  let some l := Auth.beginLogin s req.query time (← randomText) | return problem 400 "invalid_request"
  let b := rt.config.mcp
  return setCookie b "flow" (Auth.cookie s l) s.lifetime.login (pollPage b s l false)

def poll (rt : Runtime) (req : Input) : IO Reply := do
  let b := rt.config.mcp
  let s := rt.auth
  let time ← now
  let some l := Auth.resume s (req.cookie (cookieName b "flow")) time | return problem 400 "invalid_request"
  let code ← randomText
  rt.logins.atomically do
    let st := (← getThe Auth.State).live time
    if req.method == "GET" then return pollPage b s l (st.approved.any (Auth.matchesLogin s l))
    let some params := req.post b | return problem 403 "invalid_origin"
    unless req.header "origin" == b.origin do return problem 403 "invalid_origin"
    let args := [("iss",s.issuer)] ++ (if l.state.isEmpty then [] else [("state",l.state)])
    let finish := fun pair => setCookie b "flow" "" 0 (redirect (withQuery l.redirect (pair::args)))
    if field params "cancel" == "yes" then
      set {st with approved := st.approved.filter (!Auth.matchesLogin s l ·)}
      return finish ("error","access_denied")
    let some next := Auth.redeem s st l time code | return problem 409 "authorization_pending"
    set next
    return finish ("code",code)

end Gateway.Web
