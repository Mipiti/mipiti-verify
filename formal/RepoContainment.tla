--------------------------- MODULE RepoContainment ---------------------------
(***************************************************************************)
(* Every file the runner reads, counts or hashes on the platform's behalf  *)
(* lies under the project root it was given, and is neither a file on the  *)
(* secret-file list nor one the checkout's VCS reports ignored or          *)
(* untracked (file_access.refusal, verifiers.safe_resolve_path, safe_glob, *)
(* resolve_scope_files, cited_spans, runner._source_digest).               *)
(*                                                                         *)
(* A path an assertion or the platform supplies is raw: what it resolves   *)
(* to is the file system's business (a ``..`` segment, an absolute path, a *)
(* link anywhere along it), so resolution here is an arbitrary function    *)
(* from the base a path is taken against and the raw path to a resolved    *)
(* one, and TLC ranges over every such function. Inside is the set of      *)
(* resolved paths under the project root. Listed is the set of resolved   *)
(* paths the secret-file list names, and ListedRaw the raw paths whose own *)
(* name it names. What the VCS reports is chosen at the start, any set of  *)
(* paths: the empty set is a checkout with no VCS, or one that failed, so  *)
(* every case of rule 3 is covered by the one variable.                    *)
(*                                                                         *)
(* The sources of reads: a verifier's file parameter, a mechanism's file,  *)
(* a cited span and a file the source digest hashes, each one raw path; a  *)
(* glob pattern (test_exists, tier two's source loading), a set of raw     *)
(* matches, each refused one left out, its pattern refused when absolute   *)
(* or climbing; a scope, a set of raw matches refused whole where one is   *)
(* outside or listed, a file the VCS reports left out; and a component's   *)
(* path, which moves the base every later path is taken against.          *)
(*                                                                         *)
(* Contained: every path read is inside, and so is the base.               *)
(* Permitted: no path read is listed or one the VCS reports.               *)
(***************************************************************************)
EXTENDS FiniteSets

CONSTANTS
    Paths,      \* resolved paths
    Inside,     \* the resolved paths under the project root
    Root,       \* the project root itself
    Raw,        \* raw paths an assertion or the platform may supply
    Listed,     \* resolved paths on the secret-file list
    ListedRaw,  \* raw paths whose own name is on the list
    Mutant      \* "none", or the guard a mutant drops

ASSUME Inside \subseteq Paths /\ Root \in Inside /\ Listed \subseteq Paths
       /\ ListedRaw \subseteq Raw

VARIABLES
    resolve,    \* [base -> [raw -> resolved]]: the file system
    excluded,   \* what the VCS reports ignored or untracked ({} = no VCS)
    base,       \* what later paths are taken against
    read,       \* every resolved path read, counted or hashed
    refused,    \* whether a request was refused
    held        \* whether a path inside the root was refused by the list or VCS

vars == <<resolve, excluded, base, read, refused, held>>

M(name) == Mutant = name

TypeOK ==
    /\ resolve \in [Paths -> [Raw -> Paths]]
    /\ excluded \subseteq Paths
    /\ base \in Paths
    /\ read \subseteq Paths
    /\ refused \in BOOLEAN
    /\ held \in BOOLEAN

Init ==
    /\ resolve \in [Paths -> [Raw -> Paths]]
    /\ excluded \in SUBSET Paths
    /\ base = Root /\ read = {} /\ refused = FALSE /\ held = FALSE

\* Rule 1, the root: the resolved path is under it (the mutant named for the
\* source: no guard).
Kept(src, p) == p \in Inside \/ M(src)

\* The mutant dropping rules 2 and 3 for each source.
ListMutant == [file |-> "file_list", mechanism |-> "mechanism_list", span |-> "span_list",
               digest |-> "digest_list", glob |-> "glob_list"]

\* Rules 2 and 3: the resolved path is not listed (the ``raw_name`` mutant
\* asks the raw path's own name instead) and not one the VCS reports (the
\* ``vcs`` mutant: never asked). The mutant ``ListMutant[src]`` drops both
\* for that source.
Clear(src, r, p) ==
    \/ M(ListMutant[src])
    \/ /\ IF M("raw_name") THEN r \notin ListedRaw ELSE p \notin Listed
       /\ (p \notin excluded \/ M("vcs"))

\* A verifier's file parameter, a mechanism's file, a cited span, a file the
\* source digest hashes: read where kept and clear, else refused.
ReadOne(src, r) ==
    LET p == resolve[base][r] IN
    /\ IF Kept(src, p) /\ Clear(src, r, p)
          THEN read' = read \cup {p} /\ UNCHANGED <<refused, held>>
          ELSE /\ refused' = TRUE /\ UNCHANGED read
               /\ held' = (held \/ p \in Inside)
    /\ UNCHANGED <<resolve, excluded, base>>

\* A glob pattern matching ``ms``: refused when the pattern itself is
\* absolute or climbs (``safe``); else every match kept and clear is read or
\* counted, each other match left out. Containment rests on the matches'
\* guard alone (TLC finds no violation with the pattern's refusal dropped):
\* the refusal is so a pattern that could only reach outside fails the check
\* by name rather than by matching nothing.
Glob(ms, safe) ==
    /\ IF ~safe
          THEN refused' = TRUE /\ UNCHANGED read
          ELSE read' = read \cup {resolve[base][x]:
                   x \in {y \in ms: Kept("glob_match", resolve[base][y])
                                    /\ Clear("glob", y, resolve[base][y])}}
               /\ UNCHANGED refused
    /\ UNCHANGED <<resolve, excluded, base, held>>

\* A scope's matches ``ms``: refused whole where one resolves outside or is
\* listed (a claim over every file of a scope cannot leave one out); else
\* every match is read but those the VCS reports, which are not source.
Scope(ms) ==
    LET ps == {resolve[base][x]: x \in ms} IN
    /\ IF \E p \in ps: p \notin Inside \/ (p \in Listed /\ ~M("scope_list"))
          THEN refused' = TRUE /\ UNCHANGED read
          ELSE read' = read \cup {p \in ps: p \notin excluded \/ M("vcs")}
               /\ UNCHANGED refused
    /\ UNCHANGED <<resolve, excluded, base, held>>

\* A component's path: the base moves to it where kept, else the run stops.
Component(r) ==
    LET p == resolve[base][r] IN
    /\ IF Kept("component", p) THEN base' = p /\ UNCHANGED refused
                               ELSE refused' = TRUE /\ UNCHANGED base
    /\ UNCHANGED <<resolve, excluded, read, held>>

Sources == {"file", "mechanism", "span", "digest"}

Next ==
    \/ \E r \in Raw: \/ \E src \in Sources: ReadOne(src, r)
                     \/ Component(r)
    \/ \E ms \in SUBSET Raw, safe \in BOOLEAN: Glob(ms, safe)
    \/ \E ms \in SUBSET Raw: Scope(ms)

Spec == Init /\ [][Next]_vars

Contained == read \subseteq Inside /\ base \in Inside

Permitted == read \cap (Listed \cup excluded) = {}

\* Witnesses: each must be reachable (TLC finds it violated).
\* A request that would leave the root is refused.
WitRefused == ~refused
\* A component moves the base, and a file is read under it.
WitMoved == ~(base # Root /\ read # {})
\* A path inside the root is refused by the list or the VCS.
WitHeld == ~held
=============================================================================
