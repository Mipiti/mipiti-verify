----------------------- MODULE ExceptionPlaceProofs -----------------------
\* Proof of ExceptionPlace.tla's OnlyRead for files of any length over any
\* texts, checked by TLAPS (tlapm). TLC checks it, and MovedPasses, at files of
\* three functions. Only the shipped rule is proved (Mutant = "none"); the
\* mutants are the model checker's.

EXTENDS ExceptionPlace, TLAPS

ASSUME Shipped == Mutant = "none"

\* Every exception taken is for a call of the text it was read in, no two for
\* one call and none for two.
Matched == \A t \in taken : code[t[2]] = read[t[1]]
OneCall == \A t, u \in taken : t[1] = u[1] <=> t[2] = u[2]
AllTaken == passed => \A p \in RiskyIn(code) : Taken(p)

Inv == TypeOK /\ Matched /\ OneCall /\ AllTaken

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, Matched, OneCall, AllTaken

LEMMA TakeStep == ASSUME Inv, NEW e \in excepted, NEW p \in DOMAIN code, Take(e, p), ~passed PROVE Inv'
<1>1. taken' = taken \cup {<<e, p>>} /\ p \in RiskyIn(code) /\ code[p] = read[e] /\ ~Taken(p) /\ ~Used(e)
    BY Shipped DEF Take, Free, Names
<1>2. TypeOK' BY <1>1 DEF Inv, TypeOK, Take, RiskyIn
<1>3. Matched' BY <1>1 DEF Inv, Matched, Take
<1>4. OneCall' BY <1>1 DEF Inv, OneCall, Taken, Used
<1>5. AllTaken' BY DEF Take, AllTaken
<1> QED BY <1>2, <1>3, <1>4, <1>5 DEF Inv

Early == passed => judged

LEMMA NextInv == Inv /\ Early /\ [Next]_vars => Inv' /\ Early'
<1> SUFFICES ASSUME Inv, Early, [Next]_vars PROVE Inv' /\ Early' OBVIOUS
<1>1. CASE UNCHANGED vars
    BY <1>1 DEF vars, Inv, Early, TypeOK, Matched, OneCall, AllTaken, Taken, RiskyIn
<1>2. ASSUME NEW e \in excepted, FindNone(e) PROVE Inv' /\ Early'
    BY <1>2 DEF FindNone, Inv, Early, TypeOK, Matched, OneCall, AllTaken, Taken, RiskyIn
<1>3. ASSUME NEW e \in excepted, NEW p \in DOMAIN code, Take(e, p) PROVE Inv' /\ Early'
    BY <1>3, TakeStep DEF Take, Early
<1>4. CASE Judge
    BY <1>4 DEF Judge, Inv, Early, TypeOK, Matched, OneCall, AllTaken, Taken, RiskyIn
<1> QED BY <1>1, <1>2, <1>3, <1>4 DEF Next

LEMMA Gives == Inv => OnlyRead
<1> SUFFICES ASSUME Inv, passed PROVE \E own \in [RiskyIn(code) -> excepted] :
        /\ \A p \in RiskyIn(code) : read[own[p]] = code[p]
        /\ \A p, q \in RiskyIn(code) : own[p] = own[q] => p = q
    BY DEF OnlyRead
<1> DEFINE own == [p \in RiskyIn(code) |-> CHOOSE e \in excepted : <<e, p>> \in taken]
<1>1. ASSUME NEW p \in RiskyIn(code) PROVE own[p] \in excepted /\ <<own[p], p>> \in taken
    <2>1. PICK t \in taken : t[2] = p BY DEF Inv, AllTaken, Taken
    <2>2. t[1] \in excepted /\ t = <<t[1], p>> BY <2>1 DEF Inv, TypeOK
    <2> QED BY <2>1, <2>2
<1>2. own \in [RiskyIn(code) -> excepted] BY <1>1
<1>3. \A p \in RiskyIn(code) : read[own[p]] = code[p]
    <2> TAKE p \in RiskyIn(code)
    <2>1. <<own[p], p>> \in taken BY <1>1
    <2> HIDE DEF own
    <2> QED BY <2>1 DEF Inv, Matched
<1>4. \A p, q \in RiskyIn(code) : own[p] = own[q] => p = q
    <2> TAKE p, q \in RiskyIn(code)
    <2>1. <<own[p], p>> \in taken /\ <<own[q], q>> \in taken BY <1>1
    <2> HIDE DEF own
    <2> QED BY <2>1 DEF Inv, OneCall
<1> HIDE DEF own
<1> QED BY <1>2, <1>3, <1>4

THEOREM Spec => []OnlyRead
<1>1. Init => Early BY DEF Init, Early
<1> QED BY InitInv, NextInv, Gives, <1>1, PTL DEF Spec
=============================================================================
