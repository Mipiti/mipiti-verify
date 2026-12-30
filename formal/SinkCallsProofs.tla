-------------------------- MODULE SinkCallsProofs --------------------------
\* Proof of SinkCalls.tla's NoneReaches and SomethingJudged for any set of names,
\* any number of calls and renamings and chains of any length, checked by TLAPS
\* (tlapm). TLC
\* checks it at three names and two calls. Only the shipped rule is proved
\* (Mutant = "none"); the mutants are the model checker's.

EXTENDS SinkCalls, TLAPS

ASSUME Shipped == Mutant = "none"

\* Once judged, nothing more leads to a known name; and after a pass every call
\* left unexcused shows its name, and gives a known one only what was judged.
Closed == judged => \A n \in Names : ~Leads(n)
AllGood == passed => judged /\ (\A c \in calls : ~Flagged(c)) /\ (\E c \in calls : IsSite(c))
Away == passed => at \notin known
Still == ~judged => at = Nowhere

Inv == TypeOK /\ Sink \in known /\ Closed /\ AllGood /\ Away /\ Still

USE Shipped, NamesAreNames DEF Values, Calls, Still, Scopes, Renamings, IsSite

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, Closed, AllGood, Away

LEMMA FindStep == ASSUME Inv, NEW n \in Names, Find(n) PROVE Inv'
BY DEF Inv, TypeOK, Closed, AllGood, Away, Find

LEMMA JudgeStep == ASSUME Inv, Judge PROVE Inv'
<1>1. TypeOK' /\ (Sink \in known)' /\ Still' BY DEF Inv, TypeOK, Judge
<1>2. Closed' BY DEF Judge, Closed, Leads, HandsOn, StandsFor
<1>3. AllGood' BY DEF Inv, TypeOK, Judge, AllGood, Flagged
<1>4. Away' BY DEF Inv, TypeOK, Judge, Away
<1> QED BY <1>1, <1>2, <1>3, <1>4 DEF Inv

LEMMA GiveStep == ASSUME Inv, NEW c \in calls, NEW n \in Names, Give(c, n) PROVE Inv'
<1>1. passed => n \notin known
    BY DEF Inv, TypeOK, AllGood, Give, Goes, Flagged
<1> QED BY <1>1 DEF Inv, TypeOK, Closed, AllGood, Away, Give, Leads, HandsOn, StandsFor, Flagged

LEMMA HandOnStep == ASSUME Inv, NEW c \in calls, NEW n \in Names, HandOn(c, n) PROVE Inv'
<1>1. ASSUME passed, n \in known PROVE FALSE
    <2>1. c.in \in Names /\ c.in \notin known /\ judged
        BY <1>1 DEF Inv, TypeOK, Away, AllGood, HandOn
    <2>2. CASE c \in excused
        <3>1. c.shown /\ c.name \in known BY <1>1, <2>2 DEF HandOn, Goes
        <3>2. HandsOn(c.in) BY <3>1, <2>2 DEF HandsOn, HandOn
        <3> QED BY <3>2, <2>1 DEF Inv, Closed, Leads
    <2>3. CASE c \notin excused
        BY <1>1, <2>3 DEF Inv, AllGood, HandOn, Goes, Flagged
    <2> QED BY <2>2, <2>3
<1> QED BY <1>1 DEF Inv, TypeOK, Closed, AllGood, Away, HandOn, Leads, HandsOn, StandsFor, Flagged

LEMMA FollowStep == ASSUME Inv, NEW r \in renamed, Follow(r) PROVE Inv'
<1>1. r[1] \in Names /\ r[2] \in Names BY DEF Inv, TypeOK
<1>2. ASSUME passed, r[2] \in known PROVE FALSE
    <2>1. r[1] \notin known /\ judged BY <1>2 DEF Inv, Away, AllGood, Follow
    <2>2. StandsFor(r[1]) BY <1>2 DEF StandsFor
    <2> QED BY <1>1, <2>1, <2>2 DEF Inv, Closed, Leads
<1> QED BY <1>1, <1>2 DEF Inv, TypeOK, Closed, AllGood, Away, Follow, Leads, HandsOn, StandsFor, Flagged

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. CASE UNCHANGED vars
    BY <1>1 DEF vars, Inv, TypeOK, Closed, AllGood, Away, Leads, HandsOn, StandsFor, Flagged
<1>2. CASE Next BY <1>2, FindStep, JudgeStep, GiveStep, HandOnStep, FollowStep DEF Next
<1> QED BY <1>1, <1>2

THEOREM Spec => [](NoneReaches /\ SomethingJudged)
<1>1. Inv => NoneReaches /\ SomethingJudged
    BY DEF Inv, Away, AllGood, NoneReaches, SomethingJudged
<1> QED BY InitInv, NextInv, <1>1, PTL DEF Spec
=============================================================================
