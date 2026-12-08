----------------------- MODULE AuditPostQuantumProofs -----------------------
\* Proof of AuditPostQuantum.tla's properties for the shipped verifier
\* (Mutant = "none"), checked by TLAPS (tlapm). TLC checks them over every
\* artifact and package of the module; here they are proved for every
\* artifact and package as a fact about Accept and PinAccept, so they hold
\* whatever any step leaves behind. The mutants are the model checker's.

EXTENDS AuditPostQuantum, TLAPS

ASSUME Shipped == Mutant = "none"

USE Shipped DEF M, KP, KA, NOKEY, BAD, Keys, OptKey

\* --- one artifact ---------------------------------------------------------

LEMMA RequireLemma ==
    \A a \in ArtifactSpace : Accept(a) /\ a.require => a.sigBy = KP /\ a.sigOver = "msg"
BY DEF ArtifactSpace, Artifacts, Accept, Status, Anchored, Companion, Required,
       Kid, FromSet, KeyUsed

LEMMA PairingLemma ==
    \A a \in ArtifactSpace :
        Accept(a) /\ a.trusted /\ a.companion = KP => a.sigBy = KP /\ a.sigOver = "msg"
BY DEF ArtifactSpace, Artifacts, Accept, Status, Anchored, Companion, Required,
       Kid, FromSet, KeyUsed

LEMMA NamedLemma ==
    \A a \in ArtifactSpace :
        Accept(a) /\ a.named \in Keys => a.sigBy = a.named /\ a.sigOver = "msg"
BY DEF ArtifactSpace, Artifacts, Accept, Status, Anchored, Companion, Required,
       Kid, FromSet, KeyUsed

LEMMA ClassicalLemma ==
    \A a \in ArtifactSpace :
        Accept(a) /\ a.sigBy = NOKEY =>
            ~a.require /\ ~(a.trusted /\ a.companion = KP) /\ a.named = NOKEY
BY DEF ArtifactSpace, Artifacts, Accept, Status, Anchored, Companion, Required,
       Kid, FromSet, KeyUsed

ArtInv == /\ art \in ArtifactSpace
          /\ RequireMeansCompanion /\ PairingRefusesStrip
          /\ NamedKeyHolds /\ ClassicalOnlyWhenAllowed

LEMMA ArtInvHolds == art \in ArtifactSpace => ArtInv
BY RequireLemma, PairingLemma, NamedLemma, ClassicalLemma
   DEF ArtInv, RequireMeansCompanion, PairingRefusesStrip, NamedKeyHolds,
       ClassicalOnlyWhenAllowed

THEOREM ArtifactSafety == Spec_artifact => []ArtInv
<1>1. Init_artifact => ArtInv
  BY ArtInvHolds DEF Init_artifact
<1>2. ArtInv /\ [Next]_vars => ArtInv'
  <2> SUFFICES ASSUME ArtInv, [Next]_vars PROVE ArtInv' OBVIOUS
  <2>1. art' = art BY DEF Next, vars
  <2>2. art' \in ArtifactSpace BY <2>1 DEF ArtInv
  <2> QED BY <2>2, RequireLemma, PairingLemma, NamedLemma, ClassicalLemma
          DEF ArtInv, RequireMeansCompanion, PairingRefusesStrip, NamedKeyHolds,
              ClassicalOnlyWhenAllowed
<1> QED BY <1>1, <1>2, PTL DEF Spec_artifact

\* --- a package under the pin -------------------------------------------

LEMMA EveryRowLemma ==
    \A p \in Packages :
        p.pin /\ PinAccept(p) => \A x \in RowIds : p.rows[x].sigBy = KP /\ p.rows[x].over = "own"
BY DEF Packages, Rows, RowIds, PinAccept, Checked, PinOK

\* The shipped pin checks every row, and changing a row's workspace field
\* changes nothing the check reads.
LEMMA CheckedAll == \A p \in Packages : Checked(p) = RowIds
BY DEF Checked

LEMMA NoMetadataLemma ==
    \A p \in Packages : \A x \in RowIds, w \in {"pinned", "other"} :
        PinAccept(p) = PinAccept([p EXCEPT !.rows[x].ws = w])
<1> SUFFICES ASSUME NEW p \in Packages, NEW x \in RowIds, NEW w \in {"pinned", "other"}
             PROVE PinAccept(p) = PinAccept([p EXCEPT !.rows[x].ws = w])
  OBVIOUS
<1> DEFINE q == [p EXCEPT !.rows[x].ws = w]
<1>1. q.pin = p.pin
  BY DEF Packages
<1>2. \A y \in RowIds : /\ q.rows[y].sigBy = p.rows[y].sigBy
                        /\ q.rows[y].over = p.rows[y].over
                        /\ q.rows[y].claim = p.rows[y].claim
  BY DEF Packages, Rows, RowIds
<1>3. Checked(q) = RowIds /\ Checked(p) = RowIds
  BY DEF Checked
<1> QED BY <1>1, <1>2, <1>3 DEF PinAccept, PinOK

PinInv == pkg \in Packages /\ PinEveryRow /\ PinReadsNoMetadata

LEMMA PinInvHolds == pkg \in Packages => PinInv
BY EveryRowLemma, NoMetadataLemma DEF PinInv, PinEveryRow, PinReadsNoMetadata

THEOREM PinSafety == Spec_pin => []PinInv
<1>1. Init_pin => PinInv
  BY PinInvHolds DEF Init_pin
<1>2. PinInv /\ [Next]_vars => PinInv'
  <2> SUFFICES ASSUME PinInv, [Next]_vars PROVE PinInv' OBVIOUS
  <2>1. pkg' = pkg BY DEF Next, vars
  <2>2. pkg' \in Packages BY <2>1 DEF PinInv
  <2> QED BY <2>2, EveryRowLemma, NoMetadataLemma DEF PinInv, PinEveryRow, PinReadsNoMetadata
<1> QED BY <1>1, <1>2, PTL DEF Spec_pin
=============================================================================
