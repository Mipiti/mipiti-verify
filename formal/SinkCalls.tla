----------------------------- MODULE SinkCalls -----------------------------
\* Which calls the sound witnesses judge (src/mipiti_verify/verifiers/sound.py),
\* and why a pass means no unjudged value reaches the sink.
\*
\* A scope is a set of calls and of renamings. A call stands in a function,
\* names what it calls (or does not show the name: a name looked up as text or
\* computed when the code runs), writes before the name what the declaration
\* writes there or something else, and gives it a value that is judged good,
\* that is the function's own parameter, or that is anything else. A renaming
\* gives a name to what another name stands for.
\*
\* The check starts from the declared sink and adds every name that stands for
\* one it knows, and every function that hands its parameter to one it knows at
\* a call a reviewer excused. When nothing is left to add it judges: a call of a
\* known name with a value not judged good, and a call whose name is not shown,
\* each fail it unless a reviewer excused that call. What is written before a
\* name decides nothing, and a scope with no call of a known name fails.
\*
\* Then the code runs: a value nobody judged or excused is given to a name, and
\* goes on wherever that name leads, whatever is written before it. NoneReaches
\* says that after a pass it never arrives at the sink, and SomethingJudged that
\* a pass is never for want of a call.

EXTENDS Naturals, FiniteSets

CONSTANTS
    Names,      \* every name in the scope; a function is known by its name
    Sink,       \* the declared sink's name
    Nowhere,    \* no value is under way
    Mutant      \* "none", or the guard the model checker takes away

ASSUME NamesAreNames == Sink \in Names /\ Nowhere \notin Names

VARIABLES
    calls,      \* the calls in scope
    excused,    \* those a reviewer excused
    renamed,    \* <<new name, the name it is given to>>
    known,      \* the names the check has found to lead to the sink
    judged,     \* whether the check has given its verdict
    passed,     \* the verdict
    at          \* the name an unjudged value has been given to

vars == <<calls, excused, renamed, known, judged, passed, at>>

Values == {"good", "parameter", "other"}
Calls == [in : Names, name : Names, shown : BOOLEAN, as_declared : BOOLEAN, gives : Values]

\* What a scope may hold. The model checker is given the two that follow, a
\* scope of at most two calls and one renaming, in their place.
Scopes == SUBSET Calls
Renamings == SUBSET (Names \X Names)
SmallScopes == {{}} \cup {{c, d} : c \in Calls, d \in Calls}
SmallRenamings == {{}} \cup {{r} : r \in Names \X Names}

Init ==
    /\ calls \in Scopes
    /\ excused \in SUBSET calls
    /\ renamed \in Renamings
    /\ known = {Sink}
    /\ judged = FALSE
    /\ passed = FALSE
    /\ at = Nowhere

HandsOn(n) ==       \* a function whose callers decide what an excused call is given
    \E c \in excused : /\ c.in = n /\ c.shown /\ c.name \in known /\ c.gives = "parameter"
                       /\ Mutant # "excused_unfollowed"

StandsFor(n) ==
    \E r \in renamed : r[1] = n /\ r[2] \in known /\ Mutant # "renamed_unfollowed"

Leads(n) == n \notin known /\ (HandsOn(n) \/ StandsFor(n))

Find(n) ==
    /\ ~judged
    /\ Leads(n)
    /\ known' = known \cup {n}
    /\ UNCHANGED <<calls, excused, renamed, judged, passed, at>>

Flagged(c) ==
    /\ c \notin excused
    /\ \/ ~c.shown /\ Mutant # "hidden_unflagged"
       \/ /\ c.shown /\ c.name \in known
          /\ c.as_declared \/ Mutant # "place_compared"
          /\ c.gives = "other" \/ (c.gives = "parameter" /\ Mutant # "parameter_unflagged")

IsSite(c) == c.shown /\ c.name \in known

Judge ==
    /\ ~judged
    /\ Mutant = "stops_early" \/ \A n \in Names : ~Leads(n)
    /\ judged' = TRUE
    /\ passed' = /\ \A c \in calls : ~Flagged(c)
                 /\ (\E c \in calls : IsSite(c)) \/ Mutant = "none_is_enough"
    /\ UNCHANGED <<calls, excused, renamed, known, at>>

\* A call gives its value to the name it shows, or to any name at all. A
\* reviewer who excuses a call that shows no name says it is not the sink's.
Goes(c, n) == IF c.shown THEN n = c.name ELSE c \notin excused

Give(c, n) ==
    /\ judged /\ at = Nowhere
    /\ c.gives = "other" /\ c \notin excused
    /\ Goes(c, n)
    /\ at' = n
    /\ UNCHANGED <<calls, excused, renamed, known, judged, passed>>

HandOn(c, n) ==
    /\ judged /\ at = c.in
    /\ c.gives = "parameter"
    /\ Goes(c, n)
    /\ at' = n
    /\ UNCHANGED <<calls, excused, renamed, known, judged, passed>>

Follow(r) ==
    /\ judged /\ at = r[1]
    /\ at' = r[2]
    /\ UNCHANGED <<calls, excused, renamed, known, judged, passed>>

Next ==
    \/ \E n \in Names : Find(n)
    \/ Judge
    \/ \E c \in calls, n \in Names : Give(c, n) \/ HandOn(c, n)
    \/ \E r \in renamed : Follow(r)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ calls \in SUBSET Calls
    /\ excused \in SUBSET calls
    /\ renamed \in SUBSET (Names \X Names)
    /\ known \in SUBSET Names
    /\ judged \in BOOLEAN
    /\ passed \in BOOLEAN
    /\ at \in Names \cup {Nowhere}

NoneReaches == passed => at # Sink

SomethingJudged == passed => \E c \in calls : IsSite(c)

\* Reachable states the check must have, each stated as its denial.
WitFollowed == ~(passed /\ Cardinality(known) = 3)
WitFailed == ~(judged /\ ~passed)
WitUnderWay == ~(passed /\ at # Nowhere)
=============================================================================
