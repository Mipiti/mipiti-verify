------------------------- MODULE ParserLoadProofs -------------------------
\* Proof of ParserLoad.tla's OnlyPinnedOpened, OnlyPinnedLoaded,
\* RunsFetchNothing and AbsenceIsSaid for any set of languages, runs of any
\* length and every content of the directory at every moment, checked by TLAPS
\* (tlapm). TLC checks them at two languages. Only the shipped guards are
\* proved (Mutant = "none"); the mutants are the model checker's.

EXTENDS ParserLoad, TLAPS

ASSUME Shipped == Mutant = "none"

Inv == TypeOK /\ OnlyPinnedOpened /\ OnlyPinnedLoaded /\ RunsFetchNothing /\ AbsenceIsSaid

USE Shipped DEF M, Good, Other, None, Contents, OnlyPinnedOpened, OnlyPinnedLoaded,
                RunsFetchNothing, AbsenceIsSaid

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK

LEMMA LoadStep ==
    ASSUME Inv, NEW l \in Languages, Load(l)
    PROVE  Inv'
<1>1. CASE placed[l] = Good
    <2>1. /\ loaded' = loaded \cup {<<l, Good>>} /\ asked' = asked \cup {l}
          /\ UNCHANGED <<archive, placed, running, opened, said, fetching>>
        BY <1>1 DEF Load
    <2>2. TypeOK' BY <2>1 DEF Inv, TypeOK
    <2>3. OnlyPinnedLoaded' BY <2>1 DEF Inv
    <2>4. AbsenceIsSaid'
        <3> SUFFICES ASSUME NEW k \in asked'
                     PROVE  k \in said' \/ \E x \in loaded': x[1] = k
            OBVIOUS
        <3>1. CASE k = l
            <4>1. <<l, Good>> \in loaded' /\ <<l, Good>>[1] = l BY <2>1
            <4> QED BY <3>1, <4>1
        <3>2. CASE k \in asked BY <3>2, <2>1 DEF Inv
        <3> QED BY <3>1, <3>2, <2>1
    <2> QED BY <2>1, <2>2, <2>3, <2>4 DEF Inv
<1>2. CASE placed[l] # Good
    <2>1. /\ said' = said \cup {l} /\ asked' = asked \cup {l}
          /\ UNCHANGED <<archive, placed, running, opened, loaded, fetching>>
        BY <1>2 DEF Load
    <2> QED BY <2>1 DEF Inv, TypeOK
<1> QED BY <1>1, <1>2

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. CASE UNCHANGED vars BY <1>1 DEF vars, Inv, TypeOK
<1>2. ASSUME NEW c \in Contents, Fetch(c) PROVE Inv' BY <1>2 DEF Fetch, Inv, TypeOK
<1>3. ASSUME NEW l \in Languages, NEW c \in Contents, Install(l, c) PROVE Inv'
    BY <1>3 DEF Install, Inv, TypeOK
<1>4. ASSUME NEW l \in Languages, NEW c \in Contents \cup {None}, Change(l, c) PROVE Inv'
    BY <1>4 DEF Change, Inv, TypeOK
<1>5. CASE Start BY <1>5 DEF Start, Inv, TypeOK
<1>6. ASSUME NEW l \in Languages, Load(l) PROVE Inv' BY <1>6, LoadStep
<1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5, <1>6 DEF Next

THEOREM Spec => [](OnlyPinnedOpened /\ OnlyPinnedLoaded /\ RunsFetchNothing /\ AbsenceIsSaid)
<1>1. Inv => (OnlyPinnedOpened /\ OnlyPinnedLoaded /\ RunsFetchNothing /\ AbsenceIsSaid) BY DEF Inv
<1> QED BY InitInv, NextInv, <1>1, PTL DEF Spec
=============================================================================
