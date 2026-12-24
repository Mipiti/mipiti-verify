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

\* --- a package ------------------------------------------------------------

\* The artifact a row's own check reads is an artifact of the module, and
\* carries the row's signature.
LEMMA RowArtifactLemma ==
    \A r \in RowSpace, aud \in Auditors :
        /\ RowArtifact(r, aud) \in ArtifactSpace
        /\ RowArtifact(r, aud).sigBy = r.sigBy
        /\ RowArtifact(r, aud).require = aud.require
        /\ (RowArtifact(r, aud).sigOver = "msg") = (r.over = "own")
BY DEF RowSpace, Rows, Auditors, RowArtifact, ArtifactSpace, Artifacts, Kinds

\* The shipped pin checks every row.
LEMMA CheckedAll == \A p \in Packages : Checked(p) = RowIds
BY DEF Checked

LEMMA EveryRowLemma ==
    \A p \in Packages :
        p.aud.pin /\ PackageAccept(p) =>
            \A x \in RowIds : p.rows[x].sigBy = KP /\ p.rows[x].over = "own"
BY CheckedAll DEF Packages, PackageAccept, PinAccept, PinOK

LEMMA PackageRequireLemma ==
    \A p \in Packages :
        p.aud.require /\ PackageAccept(p) =>
            \A x \in RowIds : p.rows[x].sigBy = KP /\ p.rows[x].over = "own"
<1> SUFFICES ASSUME NEW p \in Packages, p.aud.require, PackageAccept(p), NEW x \in RowIds
             PROVE p.rows[x].sigBy = KP /\ p.rows[x].over = "own"
  OBVIOUS
<1> DEFINE r == p.rows[x]
<1> DEFINE a == RowArtifact(r, p.aud)
<1>1. r \in RowSpace /\ p.aud \in Auditors
  BY DEF Packages
<1>2. Accept(a)
  BY DEF PackageAccept, RowOwn
<1>3. a \in ArtifactSpace /\ a.sigBy = r.sigBy /\ a.require
      /\ (a.sigOver = "msg") = (r.over = "own")
  BY <1>1, RowArtifactLemma
<1> QED BY <1>2, <1>3, RequireLemma

LEMMA DsseLemma ==
    \A p \in Packages :
        PackageAccept(p) =>
            \A x \in RowIds : p.rows[x].kind = "cdsse" =>
                p.aud.custKey /\ p.rows[x].dsse = "valid"
BY DEF Packages, PackageAccept, RowOwn

LEMMA PinnedKeyLemma ==
    \A p \in Packages :
        p.aud.custKey /\ PackageAccept(p) =>
            \A x \in RowIds : p.rows[x].kind = "cdsse" /\ p.rows[x].dsse = "valid"
BY DEF Packages, PackageAccept, RowOwn

\* A genuine DSSE row under the pin passes its own post-quantum check: the
\* pin pairs it, so its key is anchored.
LEMMA GenuineRowLemma ==
    \A r \in RowSpace, aud \in Auditors :
        aud.pin /\ r.kind = "cdsse" /\ Genuine(r) => Accept(RowArtifact(r, aud))
<1> SUFFICES ASSUME NEW r \in RowSpace, NEW aud \in Auditors,
                    aud.pin, r.kind = "cdsse", Genuine(r)
             PROVE Accept(RowArtifact(r, aud))
  OBVIOUS
<1> DEFINE a == RowArtifact(r, aud)
<1>2. /\ a.trusted /\ a.companion = KP /\ a.named = NOKEY
      /\ a.sigBy = KP /\ a.sigOver = "msg" /\ a.kid = KP /\ a.embedded = KP /\ a.algOk
  BY DEF RowArtifact, Genuine
<1>3. Companion(a) = KP /\ Required(a) = KP /\ Kid(a) = KP
  BY <1>2 DEF Companion, Required, Kid
<1>4. KeyUsed(a) = KP
  BY <1>2, <1>3 DEF KeyUsed, FromSet
<1>5. Status(a) = "dual"
  BY <1>2, <1>3, <1>4 DEF Status, FromSet
<1>6. Anchored(a)
  BY <1>3 DEF Anchored
<1> QED BY <1>5, <1>6 DEF Accept

LEMMA GenuineLemma ==
    \A p \in Packages :
        /\ p.aud.pin /\ p.aud.custKey
        /\ \A x \in RowIds :
              /\ p.rows[x].kind = "cdsse" /\ p.rows[x].dsse = "valid"
              /\ Genuine(p.rows[x])
        => PackageAccept(p)
<1> SUFFICES ASSUME NEW p \in Packages, p.aud.pin, p.aud.custKey,
                    \A x \in RowIds :
                       /\ p.rows[x].kind = "cdsse" /\ p.rows[x].dsse = "valid"
                       /\ Genuine(p.rows[x])
             PROVE PackageAccept(p)
  OBVIOUS
<1>1. \A x \in RowIds : p.rows[x] \in RowSpace /\ p.aud \in Auditors
  BY DEF Packages
<1>2. \A x \in RowIds : Accept(RowArtifact(p.rows[x], p.aud))
  BY <1>1, GenuineRowLemma
<1>3. \A x \in RowIds : RowOwn(x, p)
  BY <1>2 DEF RowOwn
<1>4. PinAccept(p)
  BY CheckedAll DEF PinAccept, PinOK, Genuine
<1> QED BY <1>3, <1>4 DEF PackageAccept

LEMMA NoMetadataLemma ==
    \A p \in Packages : \A x \in RowIds, w \in {"pinned", "other"} :
        PackageAccept(p) = PackageAccept([p EXCEPT !.rows[x].ws = w])
<1> SUFFICES ASSUME NEW p \in Packages, NEW x \in RowIds, NEW w \in {"pinned", "other"}
             PROVE PackageAccept(p) = PackageAccept([p EXCEPT !.rows[x].ws = w])
  OBVIOUS
<1> DEFINE q == [p EXCEPT !.rows[x].ws = w]
<1>1. q.aud = p.aud
  BY DEF Packages
<1>2. \A y \in RowIds : /\ q.rows[y].kind = p.rows[y].kind
                        /\ q.rows[y].sigBy = p.rows[y].sigBy
                        /\ q.rows[y].over = p.rows[y].over
                        /\ q.rows[y].claim = p.rows[y].claim
                        /\ q.rows[y].dsse = p.rows[y].dsse
  BY DEF Packages, RowSpace, Rows, RowIds
<1>3. Checked(q) = RowIds /\ Checked(p) = RowIds
  BY DEF Checked
<1>4. \A y \in RowIds : RowOwn(y, q) = RowOwn(y, p)
  BY <1>1, <1>2 DEF RowOwn, RowArtifact
<1> QED BY <1>1, <1>2, <1>3, <1>4 DEF PackageAccept, PinAccept, PinOK

PackageInv == /\ pkg \in Packages
              /\ PinEveryRow /\ PackageRequireMeansCompanion /\ DsseRowVerified
              /\ PinnedKeyOnEveryRow /\ GenuinePinnedAccepted /\ PinReadsNoMetadata

LEMMA PackageInvHolds == pkg \in Packages => PackageInv
BY EveryRowLemma, PackageRequireLemma, DsseLemma, PinnedKeyLemma, GenuineLemma,
   NoMetadataLemma
   DEF PackageInv, PinEveryRow, PackageRequireMeansCompanion, DsseRowVerified,
       PinnedKeyOnEveryRow, GenuinePinnedAccepted, PinReadsNoMetadata

THEOREM PackageSafety == Spec_package => []PackageInv
<1>1. Init_package => PackageInv
  BY PackageInvHolds DEF Init_package
<1>2. PackageInv /\ [Next]_vars => PackageInv'
  <2> SUFFICES ASSUME PackageInv, [Next]_vars PROVE PackageInv' OBVIOUS
  <2>1. pkg' = pkg BY DEF Next, vars
  <2>2. pkg' \in Packages BY <2>1 DEF PackageInv
  <2> QED BY <2>2, EveryRowLemma, PackageRequireLemma, DsseLemma, PinnedKeyLemma,
             GenuineLemma, NoMetadataLemma
          DEF PackageInv, PinEveryRow, PackageRequireMeansCompanion, DsseRowVerified,
              PinnedKeyOnEveryRow, GenuinePinnedAccepted, PinReadsNoMetadata
<1> QED BY <1>1, <1>2, PTL DEF Spec_package
=============================================================================
