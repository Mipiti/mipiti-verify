--------------------------- MODULE RepoContainment ---------------------------
(***************************************************************************)
(* Every file the runner reads, counts or hashes on the platform's behalf  *)
(* lies in the repository, and is neither a file on the secret-file list   *)
(* nor one the checkout's VCS reports ignored or untracked                 *)
(* (file_access.refusal, verifiers.safe_resolve_path, safe_glob,           *)
(* resolve_scope_files, cited_spans, runner._source_digest); and is the    *)
(* file its name means, wherever in the repository the run was started.    *)
(*                                                                         *)
(* A path an assertion or the platform supplies is raw: what it resolves   *)
(* to is the file system's business (a ``..`` segment, an absolute path, a *)
(* link anywhere along it), so resolution here is an arbitrary function    *)
(* from the base a path is taken against and the raw path to a resolved    *)
(* one, and TLC ranges over every such function. Inside is the set of      *)
(* resolved paths under the repository's root. The project root, where the *)
(* run starts, is any of them. Listed is the set of resolved              *)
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
(* outside or listed, a file the VCS reports left out.                     *)
(*                                                                         *)
(* A cited span is named from the repository's root, every other path from *)
(* the base, the directory the repository's own workflow starts the run    *)
(* in. A component's path is supplied with the assertions: it is compared  *)
(* with, and moves nothing. What CI states of a file it read (whether a    *)
(* component holds it) names it from the repository's root too: ``prefix`` *)
(* is the directory it states the base to be.                              *)
(*                                                                         *)
(* Contained: every path read is inside, and so is the base. (The code     *)
(* holds a path taken from the base to the base itself, which is less.)    *)
(* Permitted: no path read is listed or one the VCS reports.               *)
(* AsNamed: what is named from the repository's root is read from there.   *)
(* StatedWhereRead: a file is stated to be where it was read.              *)
(* StaysWhereStarted: the base is where the run was started.               *)
(***************************************************************************)
EXTENDS FiniteSets

CONSTANTS
    Paths,      \* resolved paths
    Inside,     \* the resolved paths under the repository's root
    Root,       \* the repository's root itself
    Raw,        \* raw paths an assertion or the platform may supply
    Listed,     \* resolved paths on the secret-file list
    ListedRaw,  \* raw paths whose own name is on the list
    Mutant      \* "none", or the guard a mutant drops

ASSUME Inside \subseteq Paths /\ Root \in Inside /\ Listed \subseteq Paths
       /\ ListedRaw \subseteq Raw

VARIABLES
    resolve,    \* [base -> [raw -> resolved]]: the file system
    excluded,   \* what the VCS reports ignored or untracked ({} = no VCS)
    base,       \* what a check's paths are taken against
    started,    \* ghost: where the run was started
    prefix,     \* where CI states the base to be
    read,       \* every resolved path read, counted or hashed
    named,      \* ghost: <<raw, resolved>>, what was named from the root
    refused,    \* whether a request was refused
    held        \* whether a path inside the root was refused by the list or VCS

vars == <<resolve, excluded, base, started, prefix, read, named, refused, held>>

M(name) == Mutant = name

TypeOK ==
    /\ resolve \in [Paths -> [Raw -> Paths]]
    /\ excluded \subseteq Paths
    /\ base \in Paths
    /\ started \in Paths
    /\ prefix \in Paths
    /\ read \subseteq Paths
    /\ named \subseteq Raw \X Paths
    /\ refused \in BOOLEAN
    /\ held \in BOOLEAN

Init ==
    /\ resolve \in [Paths -> [Raw -> Paths]]
    /\ excluded \in SUBSET Paths
    /\ base \in Inside
    /\ started = base
    /\ prefix = IF M("prefix_of_root") THEN Root ELSE base
    /\ read = {} /\ named = {} /\ refused = FALSE /\ held = FALSE

\* What a path of each source is taken against.
From(src) == IF src = "span" /\ ~M("span_from_base") THEN Root ELSE base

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
    LET p == resolve[From(src)][r] IN
    /\ IF Kept(src, p) /\ Clear(src, r, p)
          THEN /\ read' = read \cup {p} /\ UNCHANGED <<refused, held>>
               /\ named' = IF src = "span" THEN named \cup {<<r, p>>} ELSE named
          ELSE /\ refused' = TRUE /\ UNCHANGED <<read, named>>
               /\ held' = (held \/ p \in Inside)
    /\ UNCHANGED <<resolve, excluded, base, started, prefix>>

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
    /\ UNCHANGED <<resolve, excluded, base, started, prefix, named, held>>

\* A scope's matches ``ms``: refused whole where one resolves outside or is
\* listed (a claim over every file of a scope cannot leave one out); else
\* every match is read but those the VCS reports, which are not source.
Scope(ms) ==
    LET ps == {resolve[base][x]: x \in ms} IN
    /\ IF \E p \in ps: p \notin Inside \/ (p \in Listed /\ ~M("scope_list"))
          THEN refused' = TRUE /\ UNCHANGED read
          ELSE read' = read \cup {p \in ps: p \notin excluded \/ M("vcs")}
               /\ UNCHANGED refused
    /\ UNCHANGED <<resolve, excluded, base, started, prefix, named, held>>

\* A component's path arrives. The mutant ``component_moves`` takes later
\* files from its directory, one inside the repository.
Component(r) ==
    LET p == resolve[Root][r] IN
    /\ IF M("component_moves") /\ p \in Inside
          THEN base' = p /\ prefix' = p
          ELSE UNCHANGED <<base, prefix>>
    /\ UNCHANGED <<resolve, excluded, started, read, named, refused, held>>

Sources == {"file", "mechanism", "span", "digest"}

Next ==
    \/ \E r \in Raw: \/ \E src \in Sources: ReadOne(src, r)
                     \/ Component(r)
    \/ \E ms \in SUBSET Raw, safe \in BOOLEAN: Glob(ms, safe)
    \/ \E ms \in SUBSET Raw: Scope(ms)

Spec == Init /\ [][Next]_vars

Contained == read \subseteq Inside /\ base \in Inside

Permitted == read \cap (Listed \cup excluded) = {}

AsNamed == \A n \in named: n[2] = resolve[Root][n[1]]

StatedWhereRead == prefix = base

StaysWhereStarted == base = started

\* Witnesses: each must be reachable (TLC finds it violated).
\* A request that would leave the root is refused.
WitRefused == ~refused
\* A run whose base is below the root reads what is named from the root.
WitBelow == ~(base # Root /\ \E n \in named: n[2] \in read /\ n[2] # resolve[base][n[1]])
\* A path inside the root is refused by the list or the VCS.
WitHeld == ~held
=============================================================================
