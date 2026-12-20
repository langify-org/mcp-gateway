import Std

namespace Gateway

inductive IdKind where | upstream | endpoint | client | credential

def IdKind.valid (kind : IdKind) (s : String) : Bool :=
  !s.isEmpty && match kind with
  | .upstream =>
    s.length ≤ 32 && !s.startsWith "-" && !s.endsWith "-" &&
    s.toList.all fun c => c.isLower || c.isDigit || c == '-'
  | .endpoint | .credential =>
    s.length ≤ 64 && s.toList.all fun c => c.isAlphanum || c == '-' || c == '_'
  | .client => s.toList.length ≤ 128 && s.toList.all fun c => '!' ≤ c && c ≤ '~'

@[ext] structure Id (k : IdKind) where
  text : String
  valid : k.valid text
  deriving DecidableEq

def Id.parse (k : IdKind) (s : String) : Option (Id k) :=
  if h : k.valid s then some ⟨s,h⟩ else none

abbrev UpstreamId := Id .upstream
abbrev ClientId := Id .client
abbrev EndpointName := Id .endpoint
abbrev CredentialId := Id .credential

inductive TransportError where
  | unavailable | invalidReply | denied | limit | cancelled
  deriving BEq

end Gateway
