-------------------------- MODULE TestsWithoutKeys --------------------------
(***************************************************************************)
(* Where a CI's keys are when the project's own code runs. A step of any   *)
(* job holds some keys. `fetch-pairs` needs the API key, asks the server   *)
(* which tests a model names and writes them to a file; it runs nothing.   *)
(* `attest-dependence` and `attest-reach` read such a file and run the     *)
(* tests; `attest-construction` compiles probes, which can run a build     *)
(* script. Between the two steps anybody may exchange the file, and the    *)
(* server may name any test.                                               *)
(*                                                                         *)
(* Code that runs reads what it is handed and may read what the process    *)
(* that started it holds. So `read` is everything the project's code could *)
(* have read, `handed` what it was given outright, and `ran` the tests run *)
(* because a file named them. A step may hold two keys of its own, the one *)
(* it signs attestations with and CI's, which opens the paths the file     *)
(* names: its code may read those from the process, and is never handed    *)
(* them.                                                                   *)
(*                                                                         *)
(* `Mutant` names a guard a regression drops ("none" for the shipped       *)
(* code). `check_tests_without_keys.py` drives the shipped commands;       *)
(* `TestsWithoutKeysProofs.tla` proves the properties for any keys and     *)
(* tests.                                                                  *)
(***************************************************************************)
CONSTANTS
    Keys,       \* the Mipiti keys no test may read
    ApiKey,     \* the one the server is asked with
    OwnKeys,    \* those a step that runs tests may hold
    CiKey,      \* the one that opens the paths a file names
    Tests,      \* the tests a file may name
    Approved,   \* those a listed key approved
    Mutant

ASSUME Domain ==
    ApiKey \in Keys /\ CiKey \in OwnKeys /\ OwnKeys \cap Keys = {} /\ Approved \subseteq Tests

M(name) == Mutant = name
Held == SUBSET (Keys \cup OwnKeys)

VARIABLES file, read, handed, ran
vars == <<file, read, handed, ran>>

TypeOK ==
    /\ file \in SUBSET Tests /\ ran \in SUBSET Tests
    /\ read \in Held /\ handed \in Held

Init == file = {} /\ read = {} /\ handed = {} /\ ran = {}

\* A step holding `env` starts the project's code.
Given(env) == IF M("all_handed") THEN env ELSE env \ (Keys \cup OwnKeys)
Starts(env) == read' = read \cup env /\ handed' = handed \cup Given(env)

Fetch(env, named) ==
    /\ ApiKey \in env
    /\ file' = named
    /\ IF M("fetch_runs") THEN Starts(env) /\ ran' = ran \cup (named \cap Approved)
                          ELSE UNCHANGED <<read, handed, ran>>

Exchange(named) == file' = named /\ UNCHANGED <<read, handed, ran>>

RunTests(env) ==
    /\ env \cap Keys = {} \/ M("beside_keys")
    /\ CiKey \in env
    /\ Starts(env)
    /\ ran' = ran \cup (IF M("file_trusted") THEN file ELSE file \cap Approved)
    /\ UNCHANGED file

Compile(env) ==
    /\ env \cap Keys = {} \/ M("compile_beside_keys")
    /\ Starts(env)
    /\ UNCHANGED <<file, ran>>

Next ==
    \/ \E env \in Held : RunTests(env) \/ Compile(env)
    \/ \E named \in SUBSET Tests : Exchange(named) \/ \E env \in Held : Fetch(env, named)

Spec == Init /\ [][Next]_vars

\* No Mipiti key was ever where the project's code could read it.
NoKeyRead == read \cap Keys = {}
\* Nothing was handed a key, the step's own included.
NoKeyHanded == handed = {}
\* Whatever the file said, only approved tests ran because of it.
OnlyApprovedRan == ran \subseteq Approved

\* Witnesses: each must be reachable (TLC finds it violated).
WitRan == ran = {}
WitNamedUnapproved == file \subseteq Approved
WitOwnRead == ~(OwnKeys \subseteq read)
=============================================================================
