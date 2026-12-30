-------------------------- MODULE ExceptionPlace --------------------------
\* What a reviewed exception of the sound witnesses names
\* (src/mipiti_verify/verifiers/sound.py, _Places), and why it lets no call
\* through that no reviewer read.
\*
\* A file is a sequence of functions, each known by its text. A text in Risky
\* holds a call the check flags. A reviewer read one file and excepted some of
\* its flagged calls. The check runs over another file, which may be anything:
\* the file read, or that file with functions added, dropped, moved, changed or
\* written twice.
\*
\* An exception names the text its call was read in. The check takes them one
\* at a time, each for the first call of that text no other took. One that
\* finds none fails the check, and so does a flagged call none was taken for.
\*
\* OnlyRead: after a pass every flagged call can be given an exception of its
\* own, for a call of the same text. MovedPasses: a file that only has its
\* functions in another order needs no new review.

EXTENDS Naturals

CONSTANTS
    Texts,      \* what a function may be written as
    Risky,      \* the texts that hold a flagged call
    Length,     \* the most functions a file has
    Mutant      \* "none", or how the model checker spoils the check

ASSUME Assumed == Risky \subseteq Texts /\ Length \in Nat

VARIABLES
    read,       \* the file as it was reviewed
    excepted,   \* the places in it whose calls were excepted
    code,       \* the file the check runs over
    taken,      \* <<exception, the place it was taken for>>
    failed,     \* an exception found no call
    judged,
    passed

vars == <<read, excepted, code, taken, failed, judged, passed>>

Files == UNION {[1..n -> Texts] : n \in 0..Length}
RiskyIn(f) == {i \in DOMAIN f : f[i] \in Risky}

Init ==
    /\ read \in Files
    /\ excepted \in SUBSET RiskyIn(read)
    /\ code \in Files
    /\ taken = {}
    /\ failed = FALSE
    /\ judged = FALSE
    /\ passed = FALSE

Used(e) == \E t \in taken : t[1] = e
Taken(p) == \E t \in taken : t[2] = p

Names(e, p) ==
    /\ p \in RiskyIn(code)
    /\ CASE Mutant = "by_line" -> p = e
         [] Mutant = "by_callee" -> TRUE
         [] OTHER -> code[p] = read[e]

Free(e, p) == Names(e, p) /\ (Mutant = "takes_all" \/ ~Taken(p))

Take(e, p) ==
    /\ ~judged /\ ~Used(e)
    /\ Free(e, p)
    /\ \A q \in DOMAIN code : Free(e, q) => p <= q
    /\ taken' = taken \cup (IF Mutant = "takes_all"
                            THEN {<<e, q>> : q \in {q \in DOMAIN code : Free(e, q)}}
                            ELSE {<<e, p>>})
    /\ UNCHANGED <<read, excepted, code, failed, judged, passed>>

FindNone(e) ==
    /\ ~judged /\ ~Used(e) /\ ~failed
    /\ \A p \in DOMAIN code : ~Free(e, p)
    /\ failed' = TRUE
    /\ UNCHANGED <<read, excepted, code, taken, judged, passed>>

Judge ==
    /\ ~judged
    /\ failed \/ \A e \in excepted : Used(e)
    /\ judged' = TRUE
    /\ passed' = (~failed /\ \A p \in RiskyIn(code) : Taken(p))
    /\ UNCHANGED <<read, excepted, code, taken, failed>>

Next ==
    \/ \E e \in excepted : FindNone(e) \/ \E p \in DOMAIN code : Take(e, p)
    \/ Judge

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ read \in Files /\ code \in Files
    /\ excepted \subseteq RiskyIn(read)
    /\ taken \subseteq excepted \X RiskyIn(code)
    /\ failed \in BOOLEAN /\ judged \in BOOLEAN /\ passed \in BOOLEAN

OnlyRead ==
    passed => \E own \in [RiskyIn(code) -> excepted] :
        /\ \A p \in RiskyIn(code) : read[own[p]] = code[p]
        /\ \A p, q \in RiskyIn(code) : own[p] = own[q] => p = q

Reordered ==
    /\ DOMAIN code = DOMAIN read
    /\ \E to \in [DOMAIN read -> DOMAIN read] :
        /\ \A i, j \in DOMAIN read : to[i] = to[j] => i = j
        /\ \A i \in DOMAIN read : code[to[i]] = read[i]

MovedPasses == judged /\ excepted = RiskyIn(read) /\ Reordered => passed

\* Reachable states the check must have, each stated as its denial.
WitMoved == ~(passed /\ taken # {} /\ \A t \in taken : t[1] # t[2])
WitTwice == ~(passed /\ \E t, u \in taken : t[1] # u[1] /\ read[t[1]] = read[u[1]])
WitFailed == ~(judged /\ failed)
=============================================================================
