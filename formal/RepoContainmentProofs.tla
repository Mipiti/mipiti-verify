---------------------- MODULE RepoContainmentProofs ----------------------
\* Proof of RepoContainment.tla's Contained, Permitted, AsNamed,
\* StatedWhereRead and StaysWhereStarted for runs of any length started
\* anywhere in the repository,
\* any sets of paths and raw paths, every file system (every resolution
\* function), every secret-file list and every answer of a VCS (none
\* included), checked by TLAPS (tlapm). TLC checks it at three paths and two
\* raw paths.
\*
\* Every step adds to what is read only a resolved path its source's guards
\* kept, which is under the root, off the list and not one the VCS reports,
\* and none moves the base.
\* The file system does not change, so what was named from the root still
\* leads where it was read. Only the shipped guards are proved
\* (Mutant = "none"); the mutants are the model checker's.

EXTENDS RepoContainment, TLAPS

ASSUME Shipped == Mutant = "none"

ASSUME RootInside == Inside \subseteq Paths /\ Root \in Inside /\ Listed \subseteq Paths

Inv == TypeOK /\ Contained /\ Permitted /\ AsNamed /\ StatedWhereRead /\ StaysWhereStarted

USE Shipped, RootInside DEF Kept, M, From, AsNamed, StatedWhereRead, StaysWhereStarted

LEMMA ClearShipped ==
    ASSUME NEW src \in Sources \cup {"glob"}, NEW r, NEW p
    PROVE  Clear(src, r, p) <=> (p \notin Listed /\ p \notin excluded)
BY DEF Clear, ListMutant, Sources

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, Contained, Permitted

LEMMA ReadOneStep ==
    ASSUME Inv, NEW src \in Sources, NEW r \in Raw, ReadOne(src, r)
    PROVE  Inv'
<1> DEFINE p == resolve[From(src)][r]
<1>1. Clear(src, r, p) <=> (p \notin Listed /\ p \notin excluded)
    BY ClearShipped DEF Sources
<1>2. p \in Paths BY DEF Inv, TypeOK
<1>3. CASE Kept(src, p) /\ Clear(src, r, p)
    <2>1. read' = read \cup {p}
          /\ UNCHANGED <<refused, held, resolve, excluded, base, started, prefix>>
          /\ named' = IF src = "span" THEN named \cup {<<r, p>>} ELSE named
        BY <1>3 DEF ReadOne
    <2>2. p \in Inside /\ p \notin Listed /\ p \notin excluded BY <1>1, <1>3 DEF Sources
    <2>3. named' \subseteq Raw \X Paths BY <2>1, <1>2 DEF Inv, TypeOK
    <2>4. AsNamed' BY <2>1 DEF Inv
    <2> QED BY <2>1, <2>2, <2>3, <2>4, <1>2 DEF Inv, TypeOK, Contained, Permitted
<1>4. CASE ~(Kept(src, p) /\ Clear(src, r, p))
    <2>1. UNCHANGED <<read, named, resolve, excluded, base, started, prefix>> /\ refused' = TRUE
          /\ held' \in BOOLEAN
        BY <1>4 DEF ReadOne
    <2> QED BY <2>1 DEF Inv, TypeOK, Contained, Permitted
<1> QED BY <1>3, <1>4

LEMMA GlobStep ==
    ASSUME Inv, NEW ms \in SUBSET Raw, NEW safe \in BOOLEAN, Glob(ms, safe)
    PROVE  Inv'
<1>1. \A y \in ms: Clear("glob", y, resolve[base][y])
                   <=> (resolve[base][y] \notin Listed /\ resolve[base][y] \notin excluded)
    BY ClearShipped
<1>2. CASE ~safe BY <1>2 DEF Glob, Inv, TypeOK, Contained, Permitted
<1>3. CASE safe
    <2> DEFINE kept == {y \in ms: Kept("glob_match", resolve[base][y])
                                  /\ Clear("glob", y, resolve[base][y])}
    <2>1. read' = read \cup {resolve[base][x]: x \in kept} BY <1>3 DEF Glob
    <2>2. \A x \in kept: resolve[base][x] \in Inside
                         /\ resolve[base][x] \notin Listed /\ resolve[base][x] \notin excluded
        BY <1>1
    <2>3. UNCHANGED <<resolve, excluded, base, started, prefix, named, held>>
          /\ UNCHANGED refused
        BY <1>3 DEF Glob
    <2> QED BY <2>1, <2>2, <2>3 DEF Inv, TypeOK, Contained, Permitted
<1> QED BY <1>2, <1>3

LEMMA ScopeStep ==
    ASSUME Inv, NEW ms \in SUBSET Raw, Scope(ms)
    PROVE  Inv'
BY DEF Scope, Inv, TypeOK, Contained, Permitted

LEMMA ComponentStep ==
    ASSUME Inv, NEW r \in Raw, Component(r)
    PROVE  Inv'
BY DEF Component, Inv, TypeOK, Contained, Permitted

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. CASE \E r \in Raw, src \in Sources: ReadOne(src, r) BY <1>1, ReadOneStep
<1>2. CASE \E r \in Raw: Component(r) BY <1>2, ComponentStep
<1>3. CASE \E ms \in SUBSET Raw, safe \in BOOLEAN: Glob(ms, safe) BY <1>3, GlobStep
<1>4. CASE \E ms \in SUBSET Raw: Scope(ms) BY <1>4, ScopeStep
<1>5. CASE UNCHANGED vars BY <1>5 DEF vars, Inv, TypeOK, Contained, Permitted
<1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5 DEF Next

THEOREM Safety == Spec => []Inv
BY InitInv, NextInv, PTL DEF Spec
=============================================================================
