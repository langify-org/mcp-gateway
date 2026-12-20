import Gateway.Core

namespace Gateway.Mux

inductive Space where | name | uri
  deriving DecidableEq

def Space.sep : Space → Char
  | .name => '_'
  | .uri => '/'

def Space.rest : Space → List Char
  | .name => ['_']
  | .uri => []

structure Target where
  upstream : UpstreamId
  localName : String
  nonempty : localName ≠ ""
  deriving DecidableEq

private def cut (sep : Char) : List Char → List Char × List Char
  | [] => ([], [])
  | c :: cs => if c = sep then ([], cs)
    else let (a,b) := cut sep cs; (c :: a, b)

private theorem cut_spec (sep : Char) (xs ys : List Char) (h : sep ∉ xs) :
    cut sep (xs ++ sep :: ys) = (xs,ys) := by
  induction xs with
  | nil => simp [cut]
  | cons x xs ih =>
    simp only [List.mem_cons, not_or] at h
    simp [cut, Ne.symm h.1, ih h.2]

private theorem fresh (u : UpstreamId) (s : Space) : s.sep ∉ u.text.toList := by
  have h := u.valid
  simp only [IdKind.valid, Bool.and_eq_true, List.all_eq_true] at h
  intro hm
  have bad := h.2.2 _ hm
  cases s <;> contradiction

private def frame : Space → List Char → List Char
  | .name, cs => cs
  | .uri, cs => "x-mcpgw:".toList ++ cs

private def unframe : Space → List Char → Option (List Char)
  | .name, cs => some cs
  | .uri, 'x'::'-'::'m'::'c'::'p'::'g'::'w'::':'::cs => some cs
  | _, _ => none

def qualify (s : Space) (t : Target) : String :=
  .ofList <| frame s (t.upstream.text.toList ++ s.sep :: (s.rest ++ t.localName.toList))

def resolve (s : Space) (wire : String) : Option Target := do
  let (key,tail) := cut s.sep (← unframe s wire.toList)
  let u ← Id.parse .upstream (.ofList key)
  let name ← match s,tail with
    | .name, '_'::xs | .uri, xs => some (String.ofList xs)
    | _,_ => none
  if h : name ≠ "" then some ⟨u,name,h⟩ else none

/-- The suffix may itself contain any number of separators, including at position zero. -/
theorem roundtrip (s : Space) (t : Target) : resolve s (qualify s t) = some t := by
  have drop (cs) : unframe s (frame s cs) = some cs := by cases s <;> rfl
  simp only [resolve, qualify, String.toList_ofList, drop, bind, Option.bind,
    cut_spec _ _ _ (fresh t.upstream s), String.ofList_toList]
  cases s <;> simp only [Id.parse, t.upstream.valid, dite_eq_left, Space.rest,
     List.cons_append, List.nil_append, String.ofList_toList, t.nonempty, ne_eq, not_false_eq_true]

theorem injective (s : Space) {a b : Target} (h : qualify s a = qualify s b) : a = b := by
  simpa [roundtrip] using congrArg (resolve s) h
end Gateway.Mux
