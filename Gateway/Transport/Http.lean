import Std.Http
import Lean.Data.Json

namespace Gateway.Transport
open Lean Std.Http

abbrev Fields := List (String × String)

def field (fs : Fields) (key : String) := (fs.lookup key).getD ""

def split (s sep : String) : Option (String × String) :=
  match s.splitOn sep with
  | k :: v :: vs => some (k, String.intercalate sep (v::vs))
  | _ => none

def ascii (s : String) := s.toList.all fun c => ' ' ≤ c && c ≤ '~'

def headerOK (name value : String) : Bool :=
  !name.isEmpty && name.toList.all (fun c => c.isAlphanum || c == '-') && ascii value

def encode (s : String) := toString (URI.EncodedQueryParam.encode s)
def form (pairs : Fields) : String :=
  String.intercalate "&" <| pairs.map fun (k,v) => encode k ++ "=" ++ encode v

def parseForm (s : String) : Option Fields := do
  if s.isEmpty then return []
  let mut out := []
  for pair in s.splitOn "&" do
    let (k,v) ← split pair "="
    let name ← (← URI.EncodedQueryParam.fromString? k).decode
    let value ← (← URI.EncodedQueryParam.fromString? v).decode
    guard (!name.isEmpty && (out.lookup name).isNone)
    out := (name,value) :: out
  return out

def withQuery (base : String) (pairs : Fields) : String :=
  base ++ (if base.contains '?' then "&" else "?") ++ form pairs

def cleanPath (s : String) : Bool :=
  s.startsWith "/" && ((s.drop 1).toString.splitOn "/").all fun part =>
    !part.isEmpty && part != "." && part != ".." &&
    part.toList.all fun c => c.isAlphanum || "-._~".contains c

structure Base where
  origin : String
  host : String
  path : String
  deriving BEq

def Base.url (b : Base) := b.origin ++ b.path
def Base.secure (b : Base) := b.origin.startsWith "https://"

/-- Reject ambiguous authorities. Development HTTP is restricted to literal loopback. -/
def httpUrl (s : String) : Bool := Id.run do
  unless ascii s && !s.contains ' ' && !s.contains '\\' && !s.contains '#' do return false
  let some u := URI.parse? s | return false
  let some a := u.authority | return false
  if a.userInfo.isSome then return false
  let host := toString a.host
  let some (_,tail) := split s "://" | return false
  let authority := ((tail.splitOn "/").headD "").splitOn "?" |>.headD ""
  let suffix := match a.port with
    | .value port => ":" ++ toString port
    | _ => ""
  if a.port == .empty || a.port == .value 0 || authority.toLower != host.toLower ++ suffix ||
    host.endsWith "." then return false
  return s.startsWith "https://" ||
    (s.startsWith "http://" && ["127.0.0.1", "[::1]", "localhost"].contains host &&
      (s == "http://" ++ host || s.startsWith ("http://" ++ host ++ "/") ||
       s.startsWith ("http://" ++ host ++ ":")))

/-- HTTP loopback clients may register without a port, then select a free
ephemeral port on each launch. Every other component must match. -/
structure Redirect where
  scheme : String
  host : String
  port : Option UInt16
  resource : String

def Redirect.parse (s : String) : Option Redirect := do
  guard (httpUrl s)
  let u ← URI.parse? s
  let a ← u.authority
  let (scheme,tail) ← split s "://"
  let (noQuery,query) := (split tail "?").getD (tail,"")
  let path := ((split noQuery "/").map (fun pair => "/" ++ pair.2)).getD "/"
  guard (path == "/" || cleanPath path)
  let reserved := ["state","code","iss","error","error_uri","error_description"]
  guard ((← parseForm query).all fun (k,_) => !reserved.contains k.toLower)
  let port := match a.port with | .value n => some n | _ => none
  return ⟨scheme,(toString a.host).toLower,port,path ++ "?" ++ query⟩

def Redirect.accepts (r candidate : Redirect) : Bool :=
  let d : UInt16 := if r.scheme == "https" then 443 else 80
  r.scheme == candidate.scheme && r.host == candidate.host && r.resource == candidate.resource &&
    ((r.scheme == "http" && r.port.isNone) || r.port.getD d == candidate.port.getD d)

def Base.parse (s : String) : Option Base := do
  guard (httpUrl s && !s.contains '?')
  let (scheme,rem) ← split s "://"
  let (host,path) := match split rem "/" with
    | none => (rem,"")
    | some (host,p) => (host, if p.isEmpty then "" else "/" ++ p)
  guard (!host.isEmpty && (path.isEmpty || cleanPath path))
  return ⟨scheme ++ "://" ++ host, host, path⟩

structure Reply where
  status : Nat
  headers : Fields := []
  body : String := ""

def json (j : Json) (status := 200) : Reply :=
  ⟨status,[("content-type","application/json")],j.compress⟩

def obj := Json.mkObj
def get (j : Json) (key : String) := j.getObjValD key
def str (j : Json) (key : String) := ((get j key).getStr?).toOption.getD ""
def entries (j : Json) := (j.getObj?.toOption.map fun o => o.toList).getD []
def put (j : Json) (key : String) (v : Json) :=
  (if j.getObj?.isOk then j else obj []).setObjVal! key v
def remove (j : Json) (key : String) := obj ((entries j).filter (·.1 != key))

end Gateway.Transport
