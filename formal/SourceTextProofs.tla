------------------------- MODULE SourceTextProofs -------------------------
\* Proof of SourceText.tla's NoneUnseen for a file of any length, checked by
\* TLAPS (tlapm). TLC checks it at files of three pieces. Only the shipped rule
\* is proved (Mutant = "none"); the mutants are the model checker's.

EXTENDS SourceText, TLAPS

ASSUME Shipped == Mutant = "none"

\* Until something is refused the two readers are in step.
InStep == ~refused => ours = theirs /\ compiled \subseteq seen
Inv == file \in Seq(Pieces) /\ InStep /\ (passed => ~refused)

USE Shipped DEF Files, Pieces, AllPieces, Kinds

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, InStep

LEMMA ReadStep == ASSUME Inv, Read, ~passed PROVE Inv'
<1>1. file[at] \in Pieces BY DEF Inv, Read
<1>2. file' \in Seq(Pieces) BY DEF Inv, Read
<1>3. InStep' BY <1>1 DEF Inv, InStep, Read, Refuses, Within
<1> QED BY <1>2, <1>3 DEF Inv, Read

\* A verdict is given at the end alone, so nothing is read after a pass.
AtEnd == passed => at = Len(file) + 1

LEMMA Step == ASSUME Inv, AtEnd, [Next]_vars PROVE Inv' /\ AtEnd'
<1>1. CASE Read
    <2>1. Len(file) \in Nat /\ at \in 1..Len(file) BY <1>1 DEF Inv, Read
    <2>2. at # Len(file) + 1 BY <2>1
    <2>3. ~passed BY <2>2 DEF AtEnd
    <2>4. Inv' BY <1>1, <2>3, ReadStep
    <2>5. ~passed' BY <1>1, <2>3 DEF Read
    <2> QED BY <2>4, <2>5 DEF AtEnd
<1>2. CASE Judge BY <1>2 DEF Judge, Inv, InStep, AtEnd
<1>3. CASE UNCHANGED vars BY <1>3 DEF vars, Inv, InStep, AtEnd
<1> QED BY <1>1, <1>2, <1>3 DEF Next

THEOREM Safety == Spec => []NoneUnseen
<1>1. Init => Inv /\ AtEnd BY InitInv DEF Init, AtEnd
<1>2. Inv /\ AtEnd => NoneUnseen BY DEF Inv, InStep, NoneUnseen
<1> QED BY <1>1, <1>2, Step, PTL DEF Spec
=============================================================================
