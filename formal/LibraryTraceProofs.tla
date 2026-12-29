------------------------ MODULE LibraryTraceProofs ------------------------
\* Proof of LibraryTrace.tla's PassedCallsAreGood for any set of holders, any
\* program of any number of statements, any scope and runs of any length,
\* checked by TLAPS (tlapm). TLC checks it for programs of three statements
\* over three holders (LibraryTrace.cfg), and of two with files that open the
\* library (LibraryTraceOpen.cfg). Only the shipped guards are proved (Mutant = "none");
\* the mutants are the model checker's.

EXTENDS LibraryTrace, TLAPS

ASSUME Shipped == Mutant = "none"
ASSUME LibIsNoHolder == Lib \notin Holders

\* A pass was given on a closed and clean reading, and the object is nowhere
\* in the files read but where the run traced it.
Passed ==
    phase = "passed" =>
        /\ Closed /\ Clean
        /\ \A h \in at: h \in Seen => h \in traced
        /\ made \subseteq at \cap Holders

NotRunning == phase # "passed" => at = {Lib} /\ made = {}

Inv == TypeOK /\ Passed /\ NotRunning

USE Shipped DEF M, program, Listed, OpenShown

LEMMA InitInv == Init => Inv
<1>1. ASSUME NEW s \in Programs PROVE s \subseteq Edge /\ \A e \in s: WellPlaced(e)
    BY <1>1 DEF Programs
<1> QED BY <1>1 DEF Init, Inv, TypeOK, Passed, NotRunning, Outside

LEMMA DecideStep == Inv /\ Decide => Inv'
<1> SUFFICES ASSUME Inv, Decide PROVE Inv' OBVIOUS
<1>1. at = {Lib} /\ made = {} /\ Lib \notin Seen
    BY LibIsNoHolder DEF Decide, Inv, NotRunning, TypeOK, Seen, Outside
<1>2. Closed BY DEF Decide
<1>3. phase' = "passed" => Clean BY DEF Decide
<1>4. Closed' /\ (Clean => Clean') /\ Seen' = Seen
    BY <1>2 DEF Decide, Closed, Clean, Joins, Imports, Follows, Seen, Runs, Outside
<1> QED BY <1>1, <1>2, <1>3, <1>4 DEF Decide, Inv, TypeOK, Passed, NotRunning, Outside

\* What the run takes the scope to run is all of it.
LEMMA RanIsRuns == TypeOK /\ Closed => Ran \subseteq Runs
<1> SUFFICES ASSUME TypeOK, Closed, NEW h \in Ran PROVE h \in Runs OBVIOUS
<1>1. Runs \in SUBSET Holders /\ scope \subseteq Runs BY DEF TypeOK, Runs, Outside
<1>2. ASSUME NEW e \in edges, e.kind # "hidden", e.from # Lib, e.loc \in Runs
      PROVE {e.from, e.to} \subseteq Runs
    <2>1. e.from \in Holders /\ e.to \in Holders BY <1>2 DEF TypeOK, Edge
    <2>2. {e.from, e.to} \cap Outside \subseteq needed BY <1>2 DEF Closed, Imports
    <2> QED BY <2>1, <2>2 DEF Runs, Outside
<1> QED BY <1>1, <1>2 DEF Ran

LEMMA MoveStep ==
    ASSUME Inv, NEW e \in edges, Move(e)
    PROVE  Inv'
<1>1. /\ phase = "passed" /\ e.from \in at /\ at' = at \cup {e.to}
      /\ UNCHANGED <<program, linked, needed, traced, phase, made>>
    BY DEF Move
<1>2. /\ Closed /\ Clean /\ \A h \in at: h \in Seen => h \in traced
      /\ made \subseteq at \cap Holders
    BY <1>1 DEF Inv, Passed
<1>3. /\ e \in Edge /\ WellPlaced(e) /\ e.to \in Holders /\ e.from \in Holders \cup {Lib}
      /\ e.kind \in Kinds
    BY DEF Inv, TypeOK, Edge
<1>4. ASSUME e.to \in Seen PROVE e.to \in traced
    <2>1. CASE e.kind = "read"
        <3>1. e.loc \in Seen BY <2>1, <1>3, <1>4 DEF WellPlaced
        <3>2. CASE e.from = Lib BY <3>1, <3>2, <2>1, <1>2 DEF Closed, Follows
        <3>3. CASE e.from # Lib
            <4>1. Joins(e) BY <3>1, <3>3, <2>1 DEF Joins
            <4>2. e.from \in Seen BY <4>1, <3>3, <1>2, <1>3 DEF Closed, Seen, Outside
            <4>3. e.from \in traced BY <4>2, <1>1, <1>2
            <4> QED BY <4>3, <3>1, <2>1, <1>2 DEF Closed, Follows
        <3> QED BY <3>2, <3>3
    <2>2. CASE e.kind = "hand"
        <3>1. e.from # Lib /\ e.loc = e.from BY <2>2, <1>3 DEF WellPlaced
        <3>2. Joins(e) BY <3>1, <2>2, <1>4 DEF Joins
        <3>3. e.from \in Seen BY <3>1, <3>2, <1>2, <1>3 DEF Closed, Seen, Outside
        <3>4. e.from \in traced BY <3>3, <1>1, <1>2
        <3> QED BY <3>1, <3>3, <3>4, <2>2, <1>2 DEF Clean
    <2>3. CASE e.kind = "hidden"
        <3>1. e.loc \in Runs BY <2>3, <1>2, RanIsRuns DEF Move, Inv
        <3> QED BY <3>1, <2>3, <1>2 DEF Clean
    <2>4. CASE e.kind = "open"
        <3>1. shown[e.to] \in {"listed", "unlisted"} BY <2>4 DEF Inv, TypeOK
        <3>2. shown[e.to] # "unlisted" BY <1>4, <1>2 DEF Clean
        <3> QED BY <3>1, <3>2, <1>4, <1>3, <1>2 DEF Closed
    <2> QED BY <2>1, <2>2, <2>3, <2>4, <1>3 DEF Kinds
<1>5. \A h \in at': h \in Seen' => h \in traced' BY <1>1, <1>2, <1>4 DEF Seen
<1>6. Closed' /\ Clean' BY <1>1, <1>2 DEF Closed, Clean, Joins, Imports, Follows, Seen, Runs, Outside
<1> QED BY <1>1, <1>2, <1>3, <1>5, <1>6 DEF Inv, TypeOK, Passed, NotRunning, Outside

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. CASE UNCHANGED vars
    BY <1>1 DEF vars, Inv, TypeOK, Passed, NotRunning, Closed, Clean, Joins, Imports, Follows, Seen, Runs, Outside
<1>2. ASSUME NEW e \in edges, Link(e) PROVE Inv'
    BY <1>2 DEF Link, Inv, TypeOK, Passed, NotRunning, Outside
<1>7. ASSUME NEW e \in edges, Need(e) PROVE Inv'
    BY <1>7 DEF Need, Inv, TypeOK, Passed, NotRunning, Outside
<1>3. ASSUME NEW e \in edges, Trace(e) PROVE Inv'
    <2>1. e.to \in Holders BY DEF Inv, TypeOK, Edge
    <2> QED BY <1>3, <2>1 DEF Trace, Inv, TypeOK, Passed, NotRunning, Outside
<1>4. ASSUME NEW e \in edges, Move(e) PROVE Inv' BY <1>4, MoveStep
<1>5. CASE Decide BY <1>5, DecideStep
<1>6. ASSUME NEW h \in Holders, Call(h) PROVE Inv'
    <2>1. phase = "passed" /\ h \in at /\ made' = made \cup {h}
          /\ UNCHANGED <<program, linked, needed, traced, phase, at>>
        BY <1>6 DEF Call
    <2> QED BY <2>1 DEF Inv, TypeOK, Passed, NotRunning, Closed, Clean, Joins, Imports, Follows, Seen, Runs, Outside
<1>8. ASSUME NEW h \in Holders, TraceListed(h) PROVE Inv'
    BY <1>8 DEF TraceListed, Inv, TypeOK, Passed, NotRunning, Outside
<1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5, <1>6, <1>7, <1>8 DEF Next

LEMMA InvSuffices == Inv => PassedCallsAreGood
<1> SUFFICES ASSUME Inv, NEW h \in made, Near(h) PROVE h \in good
    BY DEF PassedCallsAreGood
<1>1. phase = "passed" BY DEF Inv, NotRunning
<1>2. /\ Closed /\ Clean /\ h \in at /\ h \in Holders
      /\ (h \in Seen => h \in traced)
    BY <1>1 DEF Inv, Passed
<1>3. h \in Seen
    <2>1. CASE h \in scope BY <2>1 DEF Seen
    <2>2. CASE \E e \in edges: e.kind # "hidden" /\ e.from # Lib /\ h \in {e.from, e.to}
                               /\ {e.from, e.to} \cap scope # {}
        <3>1. PICK e \in edges: e.kind # "hidden" /\ e.from # Lib /\ h \in {e.from, e.to}
                                /\ {e.from, e.to} \cap scope # {}
            BY <2>2
        <3>2. Joins(e) BY <3>1 DEF Joins, Seen
        <3> QED BY <3>1, <3>2, <1>2 DEF Closed, Seen, Outside
    <2> QED BY <2>1, <2>2 DEF Near
<1> QED BY <1>2, <1>3 DEF Clean

THEOREM Spec => []PassedCallsAreGood
BY InitInv, NextInv, InvSuffices, PTL DEF Spec
=============================================================================
