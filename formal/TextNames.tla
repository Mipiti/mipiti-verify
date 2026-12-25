----------------------------- MODULE TextNames -----------------------------
(***************************************************************************)
(* A text that names a file of the repository is refused, whatever is put  *)
(* around the file's path, inside it, or over it (protect.named_files).    *)
(*                                                                         *)
(* The path is the end of a file's: its last directory, a slash and its    *)
(* name, or the name alone for a file at the root. A writer starts from it *)
(* and, in any order and any number of times, puts any character before or *)
(* after it, but for a letter or a digit joined directly to it; puts marks *)
(* inside it (what is neither letter, digit, dot nor slash: emphasis,      *)
(* brackets, characters that show nothing); puts detours after a slash of  *)
(* it (another slash, a "./", a directory and back); and writes the whole  *)
(* again in an encoding that can be undone. Letters stand here as they are *)
(* compared, case and form aside.                                          *)
(*                                                                         *)
(* The reader sees the text alone. It undoes the encodings, up to a limit  *)
(* past which it refuses the text, and looks for the path's characters in  *)
(* order with nothing between them but marks and detours, and no letter or *)
(* digit joined to the first or the last.                                  *)
(*                                                                         *)
(* NothingLeaves: no text the writer makes is sent.                        *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    Chars,      \* the characters, a detour written as one
    Marks,      \* those left out of the reading
    Joiners,    \* the letters and digits that make a longer word
    Slash,
    Detour,
    Path,       \* the end of a file's path
    MaxText,    \* how long a text is written, and
    MaxWraps,   \* how many encodings deep
    Limit,      \* the encodings the reader undoes
    Mutant      \* "none", or the guard a mutant drops

ASSUME Constants ==
    /\ Marks \subseteq Chars /\ Joiners \subseteq Chars
    /\ Slash \in Chars /\ Detour \in Chars
    /\ Path \in Seq(Chars) /\ Path # <<>>
    /\ Limit \in Nat

VARIABLES
    text,       \* the text, its encodings undone
    wraps,      \* how many encodings it is written in
    at          \* ghost: where the writer has each character of the path

vars == <<text, wraps, at>>

M(name) == Mutant = name
N == Len(Path)

InsertAt(t, k, c) ==
    [i \in 1..(Len(t) + 1) |-> IF i < k THEN t[i] ELSE IF i = k THEN c ELSE t[i - 1]]

Shifted(k) == [i \in 1..N |-> IF at[i] >= k THEN at[i] + 1 ELSE at[i]]

Init == text = Path /\ wraps = 0 /\ at = [i \in 1..N |-> i]

Put(k, c) ==
    /\ Len(text) < MaxText
    /\ text' = InsertAt(text, k, c) /\ at' = Shifted(k) /\ UNCHANGED wraps

\* Any character before the path or after it, none joined to it.
Around(k, c) ==
    /\ k <= at[1] \/ k > at[N]
    /\ (k = at[1] \/ k = at[N] + 1) => c \notin Joiners
    /\ Put(k, c)

\* A mark between two characters of the path, or a detour after a slash.
Within(k, c) ==
    /\ \E i \in 1..(N - 1):
          at[i] < k /\ k <= at[i + 1] /\ (c \in Marks \/ (c = Detour /\ Path[i] = Slash))
    /\ Put(k, c)

Wrap == wraps < MaxWraps /\ wraps' = wraps + 1 /\ UNCHANGED <<text, at>>

Next == \/ \E k \in 1..(Len(text) + 1), c \in Chars: Around(k, c) \/ Within(k, c)
        \/ Wrap

Spec == Init /\ [][Next]_vars

\* --- the reader: of ``at`` it knows nothing ---------------------------------

Skipped(c, i) ==
    \/ c \in Marks /\ ~M("marks_kept")
    \/ c = Detour /\ Path[i] = Slash /\ ~M("detours_kept")

Apart(c) == c \notin Joiners /\ ~(M("marks_join") /\ c \in Marks)

ReadAt(t, f) ==
    /\ \A i \in 1..N: t[f[i]] = Path[i]
    /\ \A i \in 1..(N - 1):
          /\ f[i] < f[i + 1]
          /\ \A k \in 1..Len(t): f[i] < k /\ k < f[i + 1] => Skipped(t[k], i)
    /\ f[1] > 1 => Apart(t[f[1] - 1])
    /\ f[N] < Len(t) => Apart(t[f[N] + 1])

Names(t) == \E f \in [1..N -> 1..Len(t)]: ReadAt(t, f)

Refused ==
    IF wraps <= (IF M("one_layer") THEN 0 ELSE Limit) THEN Names(text)
    ELSE ~M("deep_passes") /\ ~M("one_layer")

NothingLeaves == Refused

\* The path TLC takes: a directory, a slash and a name.
AB == <<"a", "/", "b">>

\* Witnesses: each must be reachable (TLC finds it violated).
\* A path with a mark and a detour inside it, and words around it.
WitWithin == ~(at[1] > 1 /\ at[N] < Len(text) /\ at[N] - at[1] > N)
\* A text written deeper than the reader undoes.
WitDeep == ~(wraps > Limit)
=============================================================================
