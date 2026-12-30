----------------------------- MODULE ParserLoad -----------------------------
(***************************************************************************)
(* The parsers for languages other than Python (languages/parsers.py): what *)
(* is opened, what is loaded into a run, and when the network is used.     *)
(*                                                                         *)
(* A parser is compiled code loaded into the run's own process, so its     *)
(* content decides what the run does. The package names the archive and    *)
(* each parser in it by hash. ``Good`` is the content a name's hash is of; *)
(* ``Other`` stands for every other content. (That two contents have two   *)
(* hashes is SHA-256's part and is taken as given.)                        *)
(*                                                                         *)
(* What a fetch returns, and what lies in the directory when a run starts  *)
(* or at any moment before or after, is arbitrary: anyone who can write    *)
(* there may have put it there. A load checks the file it is about to load *)
(* and loads it in one step here; in the code nothing but the operating    *)
(* system's own loading of that file lies between the two, and in the      *)
(* image the directory is not writable to the user a run is.               *)
(*                                                                         *)
(* OnlyPinnedOpened: no archive is opened but the pinned one.              *)
(* OnlyPinnedLoaded: no content is loaded but a pinned parser's.           *)
(* RunsFetchNothing: a run never uses the network for a parser.            *)
(* AbsenceIsSaid: a language a run asked for and did not load is reported. *)
(***************************************************************************)
CONSTANTS
    Languages,  \* the languages with a pinned parser
    Mutant      \* "none", or the guard a mutant drops

Good == "good"
Other == "other"
None == "none"
Contents == {Good, Other}

VARIABLES
    archive,    \* what the last fetch, or the file named, returned
    placed,     \* [language -> content of its file in the directory]
    running,    \* whether a run (any command but install) has started
    asked,      \* languages the run asked for a parser of
    opened,     \* every archive content opened
    loaded,     \* <<language, content>> loaded into the run
    said,       \* languages reported as having no parser
    fetching    \* {"install", "run"}: who has used the network

vars == <<archive, placed, running, asked, opened, loaded, said, fetching>>

M(name) == Mutant = name

TypeOK ==
    /\ archive \in Contents \cup {None}
    /\ placed \in [Languages -> Contents \cup {None}]
    /\ running \in BOOLEAN
    /\ asked \subseteq Languages
    /\ opened \subseteq Contents
    /\ loaded \subseteq Languages \X Contents
    /\ said \subseteq Languages
    /\ fetching \subseteq {"install", "run"}

Init ==
    /\ archive = None
    /\ placed \in [Languages -> Contents \cup {None}]
    /\ running = FALSE
    /\ asked = {} /\ opened = {} /\ loaded = {} /\ said = {} /\ fetching = {}

\* ``parsers install``: whatever the address, or the file named, returns.
Fetch(c) ==
    /\ ~running
    /\ archive' = c /\ fetching' = fetching \cup {"install"}
    /\ UNCHANGED <<placed, running, asked, opened, loaded, said>>

\* The archive is opened only where its hash is the pinned one, and a parser
\* is written only where its own is.
Install(l, c) ==
    /\ ~running /\ archive # None
    /\ archive = Good \/ M("archive_unchecked")
    /\ opened' = opened \cup {archive}
    /\ placed' = IF c = Good THEN [placed EXCEPT ![l] = c] ELSE placed
    /\ UNCHANGED <<archive, running, asked, loaded, said, fetching>>

\* Anyone who can write in the directory, at any time.
Change(l, c) ==
    /\ placed' = [placed EXCEPT ![l] = c]
    /\ UNCHANGED <<archive, running, asked, opened, loaded, said, fetching>>

Start ==
    /\ ~running /\ running' = TRUE
    /\ UNCHANGED <<archive, placed, asked, opened, loaded, said, fetching>>

\* parsers.load, asked by a run.
Load(l) ==
    /\ running /\ asked' = asked \cup {l}
    /\ IF placed[l] = Good \/ (M("file_unchecked") /\ placed[l] # None)
          THEN loaded' = loaded \cup {<<l, placed[l]>>} /\ UNCHANGED <<said, fetching>>
          ELSE /\ UNCHANGED loaded
               /\ said' = IF M("absence_unsaid") THEN said ELSE said \cup {l}
               /\ fetching' = IF M("run_fetches") THEN fetching \cup {"run"} ELSE fetching
    /\ UNCHANGED <<archive, placed, running, opened>>

Next ==
    \/ \E c \in Contents: Fetch(c)
    \/ \E l \in Languages, c \in Contents: Install(l, c)
    \/ \E l \in Languages, c \in Contents \cup {None}: Change(l, c)
    \/ Start
    \/ \E l \in Languages: Load(l)

Spec == Init /\ [][Next]_vars

OnlyPinnedOpened == opened \subseteq {Good}
OnlyPinnedLoaded == \A x \in loaded: x[2] = Good
RunsFetchNothing == "run" \notin fetching
AbsenceIsSaid == \A l \in asked: l \in said \/ \E x \in loaded: x[1] = l

\* Witnesses: each must be violated, showing the behaviour is reached.
WitLoaded == loaded = {}
WitSaid == said = {}
WitInstalled == opened = {}
=============================================================================
