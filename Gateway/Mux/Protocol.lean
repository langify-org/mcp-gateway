import JsonRpcLean.Codec.Laws
import Gateway.Mux.Namespace
import Gateway.Transport.Http
import Gateway.Transport.System

namespace Gateway.Mux
open Transport Lean

def current := "2026-07-28"
def legacyVersions := ["2025-11-25","2025-06-18","2025-03-26"]
def versionKey := "io.modelcontextprotocol/protocolVersion"
def capsKey := "io.modelcontextprotocol/clientCapabilities"
def info := obj [("name",.str "mcp-gateway"),("version",.str "0.1.0")]

def response (id : JsonRpc.RequestId) (outcome : JsonRpc.Outcome) :=
  (JsonRpc.Response.mk id outcome).encode

def err (id : JsonRpc.RequestId) (code : Int) (msg : String) (status := 400) :=
  json (response id (.failure ⟨code,msg,none⟩)) status

def namedCall (method : String) (params : Json) : JsonRpc.Call :=
  ⟨method,some (.obj (params.getObj?.toOption.getD {}))⟩

def requestBody (id : JsonRpc.RequestId) (method : String) (params : Json) :=
  (JsonRpc.Request.withId id (namedCall method params)).encode

theorem requestBody_roundtrip (id : JsonRpc.RequestId) (method : String) (params : Json) :
    JsonRpc.Request.decode (requestBody id method params) =
      some (.withId id (namedCall method params)) :=
  JsonRpc.Request.roundtrip _

theorem response_roundtrip (id : JsonRpc.RequestId) (outcome : JsonRpc.Outcome) :
    JsonRpc.Response.decode (response id outcome) = some ⟨id,outcome⟩ :=
  JsonRpc.Response.roundtrip _

def notification (method : String) (params : Json) :=
  (JsonRpc.Request.notification (namedCall method params)).encode

theorem notification_spec (method : String) (params : Json) :
    JsonRpc.Spec.notification (notification method params) :=
  ⟨namedCall method params, JsonRpc.Request.encode_correct (.notification (namedCall method params))⟩

/-- MCP accepts named parameters and string or integer request IDs only. -/
def decodeMessage (j : Json) : Option (Option JsonRpc.RequestId × String × Json) := do
  guard ((JsonRpc.member? j "result").isNone && (JsonRpc.member? j "error").isNone)
  let (id,c) ← match ← JsonRpc.Request.decode j with
    | .notification c => pure (none,c)
    | .withId .null _ => none
    | .withId (.number ⟨_,_+1⟩) _ => none
    | .withId id c => pure (some id,c)
  let params := (c.params.map (·.toJson)).getD (obj [])
  guard (params.getObj?.isOk && !c.method.isEmpty)
  return (id,c.method,params)

def decodeOutcome (j : Json) : Option JsonRpc.Outcome := do
  guard (JsonRpc.member? j "method").isNone
  -- Keep the gateway's zero-scale rule. Weblib also accepts codes such as -32602.0.
  if let some e := JsonRpc.member? j "error" then
    guard (get e "code" matches .num ⟨_, 0⟩)
  let r ← JsonRpc.Response.decode j
  if let .success result := r.outcome then guard result.getObj?.isOk
  return r.outcome

def nameField : String → Option String
  | "tools/call" | "prompts/get" => some "name"
  | "resources/read" => some "uri"
  | _ => none

def encodeName (v : String) :=
  if ascii v && v.trimAscii.toString == v && !(v.startsWith "=?base64?" && v.endsWith "?=")
  then v else "=?base64?" ++ encode64 v.toUTF8 false ++ "?="

def validParam (p : String × String) := Id.run do
  let (k,v) := p
  if v.utf8ByteSize > 4096 || !headerOK k v then return false
  if encodeName v == v then return true
  let data := ((v.drop 9).dropEnd 2).toString
  return ((decode64 data false >>= String.fromUTF8?).any (encodeName · == v))

structure Call where
  id : JsonRpc.RequestId
  method : String
  params : Json
  version : String
  hints : Fields

inductive Inbound where
  | request (call : Call)
  | notification (method : String) (params : Json)

def parseCall (allowLegacy : Bool) (headers : Fields) (body : String) : Except Reply Inbound := do
  let .ok j := Json.parse body | throw (err .null (-32700) "Parse error")
  let invalid := err .null (-32600) "Invalid request"
  let some (requestId,m,p) := decodeMessage j | throw invalid
  unless headerOK "method" m do throw invalid
  let id := requestId.getD .null
  let metadata := get p "_meta"
  let header := field headers "mcp-protocol-version"
  let version := str metadata versionKey
  let hv := field headers "mcp-method"
  let hn := headers.lookup "mcp-name"
  let bad := err id (-32020) "MCP header mismatch"
  if !header.isEmpty && !version.isEmpty && header != version then throw bad
  let v := if !header.isEmpty then header else if !version.isEmpty then version
    else if m == "initialize" then str p "protocolVersion" else "2025-03-26"
  if v == current then
    if header != current || hv != m then throw bad
    if requestId.isSome && (version != current || !(get metadata capsKey).getObj?.isOk) then
      throw (err id (-32602) "Missing MCP client metadata")
  else if !allowLegacy || !legacyVersions.contains v then throw (err id (-32022) "Unsupported protocol version")
  else if !hv.isEmpty && (header.isEmpty || hv != m) then throw bad
  let expected := (nameField m).map (fun k => encodeName (str p k))
  if (v == current || hn.isSome) && hn != expected then throw bad
  let hints := headers.filter (·.1.startsWith "mcp-param-")
  unless hints.length ≤ 16 && hints.all validParam do throw bad
  match requestId with
  | none => return .notification m p
  | some rid => return .request ⟨rid,m,p,v,hints⟩

structure Catalog where
  items : String
  key : String
  space : Space

def catalog : String → Option Catalog
  | "tools/list" => some ⟨"tools","name",.name⟩
  | "prompts/list" => some ⟨"prompts","name",.name⟩
  | "resources/list" => some ⟨"resources","uri",.uri⟩
  | "resources/templates/list" => some ⟨"resourceTemplates","uriTemplate",.uri⟩
  | "tasks/list" => some ⟨"tasks","taskId",.name⟩
  | _ => none

def dispatch (c : Call) : Option (Target × Json) := do
  let isRef := c.method == "completion/complete"
  let p := if isRef then get c.params "ref" else c.params
  let k ← if isRef then
      match str p "type" with
      | "ref/prompt" => some "name"
      | "ref/resource" => some "uri"
      | _ => none
    else if ["tasks/get","tasks/cancel","tasks/update","tasks/result"].contains c.method then some "taskId"
    else nameField c.method
  let target ← resolve (if k == "uri" then .uri else .name) (str p k)
  let localParams := put p k (.str target.localName)
  return (target,if isRef then put c.params "ref" localParams else localParams)

def rename (u : UpstreamId) (space : Space) (key : String) (j : Json) :=
  let s := str j key
  if h : s ≠ "" then put j key (.str (qualify space ⟨u,s,h⟩)) else j

private def atKey (j : Json) (k : String) (f : Json → Json) :=
  if (get j k).isNull then j else put j k (f (get j k))

private def arrayMap (f : Json → Json) (v : Json) :=
  match v with | .arr xs => Json.arr (xs.map f) | _ => f v

private def content (u : UpstreamId) (v : Json) :=
  let v := if str v "type" == "resource_link" then rename u .uri "uri" v else v
  atKey v "resource" (rename u .uri "uri")

/-- Only rewrite protocol fields. Arbitrary structured tool output stays opaque. -/
private def rewriteFields (u : UpstreamId) (v : Json) : Json :=
  let v := atKey v "contents" (arrayMap (rename u .uri "uri"))
  let v := atKey v "content" (arrayMap (content u))
  let v := atKey v "messages" (arrayMap fun x => atKey x "content" (arrayMap (content u)))
  let v := atKey v "task" (rename u .name "taskId")
  rename u .name "taskId" v

def rewrite (u : UpstreamId) (v : Json) :=
  let v := atKey v "result" (rewriteFields u)
  let v := atKey v "tasks" (arrayMap (rename u .name "taskId"))
  rewriteFields u v

structure Hint where
  ttl : Nat
  shared : Bool

def Hint.meet (a b : Hint) : Hint := ⟨min a.ttl b.ttl,a.shared && b.shared⟩

theorem Hint.conservative (a b : Hint) : (a.meet b).ttl ≤ a.ttl ∧ (a.meet b).ttl ≤ b.ttl :=
  ⟨Nat.min_le_left ..,Nat.min_le_right ..⟩

def Hint.read (j : Json) : Hint :=
  ⟨(get j "ttlMs").getNat?.toOption.getD 0,str j "cacheScope" == "public"⟩

def Hint.apply (h : Hint) (j : Json) :=
  put (put j "ttlMs" (toJson h.ttl)) "cacheScope" (.str (if h.shared then "public" else "private"))

/-- An opaque upstream target is disclosed to exactly its recorded grant. -/
structure Ownership where
  grant : String
  target : String
  expires : Nat

def owns (owners : List Ownership) (grant target : String) (time : Nat) : Bool :=
  owners.any fun o => o.grant == grant && o.target == target && time < o.expires

theorem ownerWitness {owners : List Ownership} {grant target : String} {time : Nat}
    (h : owns owners grant target time) :
    ∃ o ∈ owners, o.grant = grant ∧ o.target = target ∧ time < o.expires := by
  simpa [owns,and_assoc] using h

end Gateway.Mux
