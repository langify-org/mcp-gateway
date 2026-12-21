import Gateway
import Lean.Util.CollectAxioms
import Lean.Elab.Command

open Gateway

-- Fail the build if any of the public guarantees picks up sorryAx or a new axiom.
run_cmd do
  for name in [``Mux.requestBody_roundtrip, ``Mux.response_roundtrip, ``Mux.notification_spec,
      ``Mux.roundtrip, ``Mux.injective, ``Auth.Grant.uniqueResource,
      ``Auth.singleUse, ``Auth.refresh_bound, ``Mux.ownerWitness,
      ``Mux.Hint.conservative, ``Mux.Budget.decreases] do
    let axioms ← Lean.collectAxioms name
    for ax in axioms do
      unless [``propext, ``Classical.choice, ``Quot.sound].contains ax do
        throwError "{name} depends on {ax}"
    Lean.logInfo m!"{name} uses {axioms}"
