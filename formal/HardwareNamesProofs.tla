------------------------ MODULE HardwareNamesProofs ------------------------
\* Proof of HardwareNames.tla's NoneGiven and EachJudged for any names, any
\* declared ones among them, any settings and any number of uses, checked by
\* TLAPS (tlapm). TLC checks it at a few names, two settings and two uses. Only
\* the shipped rule is proved (Mutant = "none"); the mutants are the model
\* checker's.

EXTENDS HardwareNames, TLAPS

ASSUME Shipped == Mutant = "none"

AllGood == passed => /\ judged
                     /\ \A u \in uses : ~Flagged(u)
                     /\ \A n \in Sinks : \E u \in uses : IsSite(u, n)
Still == ~judged => setting = Unset
Early == setting = Unset => bad = {}

Inv == TypeOK /\ AllGood /\ Still /\ Early /\ NoneGiven

USE Shipped, NamesAreNames DEF Gives, AllUses, Uses, Scopes, Words

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, AllGood, Still, Early, NoneGiven

LEMMA JudgeStep == ASSUME Inv, Judge PROVE Inv'
BY DEF Inv, TypeOK, AllGood, Still, Early, NoneGiven, Judge, Flagged, Read, IsSite

LEMMA BuildStep == ASSUME Inv, NEW s \in Settings, Build(s) PROVE Inv'
BY DEF Inv, TypeOK, AllGood, Still, Early, NoneGiven, Build, Flagged, Read, IsSite

LEMMA GiveStep == ASSUME Inv, NEW u \in uses, Give(u) PROVE Inv'
<1>1. TypeOK' /\ Still' /\ Early' BY DEF Inv, TypeOK, Still, Early, Give
<1>2. AllGood' BY DEF Inv, TypeOK, AllGood, Give, Flagged, Read, IsSite
<1>3. ASSUME passed, u.name \in Sinks PROVE FALSE
    <2>1. u \in Uses /\ u \notin excused /\ ~Flagged(u) BY <1>3 DEF Inv, TypeOK, AllGood, Give
    <2>2. u.whole /\ u.read = u.gives BY <2>1, <1>3 DEF Flagged, Read
    <2>3. u.gives # "other" /\ (u.gives \in Names => u.gives \in Sinks)
        BY <2>1, <2>2, <1>3 DEF Flagged, Read
    <2>4. u.gives \in bad /\ u.gives \in Names BY <2>3 DEF Give, Inv, TypeOK
    <2> QED BY <2>3, <2>4, <1>3 DEF Inv, NoneGiven
<1>4. NoneGiven' BY <1>3 DEF Inv, NoneGiven, Give
<1> QED BY <1>1, <1>2, <1>4 DEF Inv

THEOREM Safety == Spec => [](NoneGiven /\ EachJudged)
<1>1. Inv /\ [Next]_vars => Inv'
    <2> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
    <2>1. CASE UNCHANGED vars
        BY <2>1 DEF vars, Inv, TypeOK, AllGood, Still, Early, NoneGiven, Flagged, Read, IsSite
    <2> QED BY <2>1, JudgeStep, BuildStep, GiveStep DEF Next
<1>2. Inv => NoneGiven /\ EachJudged BY DEF Inv, AllGood, EachJudged
<1> QED BY <1>1, <1>2, InitInv, PTL DEF Spec
=============================================================================
