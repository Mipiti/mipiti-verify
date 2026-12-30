----------------------------- MODULE SourceText -----------------------------
\* When a source file is read at all (src/mipiti_verify/languages/source_text.py),
\* and why after a pass the check has seen every use a compiler compiles.
\*
\* A file is a row of pieces. A piece starts a comment or a string, ends one, is a
\* use of a name, or is nothing of these, and it may be one of them to the
\* compiler and another to the check: a character that ends a line for one alone,
\* two halves of a name joined, a mark some settings read. A comment or a string
\* hides every use in it from whoever reads it as one, so one such piece may hide
\* any number of uses that look the same to both. The parser may also leave a use
\* out of its tree without a word.
\*
\* The check is held to noticing each piece that may read differently, though it
\* may take others for such, and each use the parser left out. It refuses a file
\* that has either. NoneUnseen says that where it does not refuse, every use the
\* compiler finds is one it found too.

EXTENDS Naturals, Sequences

CONSTANTS
    Longest,    \* the longest file the model checker is given
    Mutant      \* "none", or the guard the model checker takes away

ASSUME LongestIsNumber == Longest \in Nat

VARIABLES
    file,       \* the pieces
    at,         \* the piece that is read next
    ours,       \* whether the check is in a comment or a string
    theirs,     \* whether the compiler is
    seen,       \* the uses the check found
    compiled,   \* those the compiler found
    refused,    \* whether the check has met something it refuses
    passed      \* the verdict

vars == <<file, at, ours, theirs, seen, compiled, refused, passed>>

Kinds == {"starts", "ends", "use", "nothing"}
AllPieces == [ours : Kinds, theirs : Kinds, noticed : BOOLEAN, shown : BOOLEAN]
\* What the check is held to.
Pieces == {p \in AllPieces : p.ours # p.theirs => p.noticed}

Files == Seq(Pieces)
SmallFiles == UNION {[1..n -> Pieces] : n \in 0..Longest}

Init ==
    /\ file \in Files
    /\ at = 1
    /\ ours = FALSE
    /\ theirs = FALSE
    /\ seen = {}
    /\ compiled = {}
    /\ refused = FALSE
    /\ passed = FALSE

\* Whether a reader that was in a comment or a string still is after a piece.
Within(was, kind) == IF was THEN kind # "ends" ELSE kind = "starts"

Refuses(p) ==
    \/ p.noticed /\ Mutant # "odd_read"
    \/ ~ours /\ p.ours = "use" /\ ~p.shown /\ Mutant # "left_out_read"

Read ==
    /\ at \in 1..Len(file)
    /\ LET p == file[at] IN
        /\ seen' = IF ~ours /\ p.ours = "use" /\ p.shown THEN seen \cup {at} ELSE seen
        /\ compiled' = IF ~theirs /\ p.theirs = "use" THEN compiled \cup {at} ELSE compiled
        /\ ours' = Within(ours, p.ours)
        /\ theirs' = Within(theirs, p.theirs)
        /\ refused' = (refused \/ Refuses(p))
    /\ at' = at + 1
    /\ UNCHANGED <<file, passed>>

Judge ==
    /\ at = Len(file) + 1
    /\ passed' = ~refused
    /\ UNCHANGED <<file, at, ours, theirs, seen, compiled, refused>>

Next == Read \/ Judge

Spec == Init /\ [][Next]_vars

NoneUnseen == passed => compiled \subseteq seen

\* Reachable states the check must have, each stated as its denial.
WitFound == ~(passed /\ compiled # {})
WitHidden == ~(passed /\ \E i \in 1..Len(file) : file[i].theirs = "use" /\ i \notin compiled)
WitRefused == ~(at = Len(file) + 1 /\ refused /\ compiled \subseteq seen)
=============================================================================
