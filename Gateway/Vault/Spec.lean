import Gateway.Core
import Weblib.Http

namespace Gateway.Vault
open Weblib Lean

structure OAuth where
  client : String
  dynamic : Bool
  secretFile : Option String
  callback : String
  issuer : String
  authorize : String
  token : String
  revoke : String
  register : String
  resource : String
  scopes : List String
  extra : Fields
  declaredCallback : String

inductive Credential where
  | fixed (path name pre : String)
  | oauth (config : OAuth)

structure Upstream where
  id : UpstreamId
  url : String
  credential : Option CredentialId
  protocol : String
  headers : Fields
  files : Fields
  timeout : Nat
  connectTimeout : Nat
  headerTimeout : Nat
  idleTimeout : Nat

end Gateway.Vault
