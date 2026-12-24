---------------------------- MODULE OneMachineKey ----------------------------
(***************************************************************************)
(* A machine's key is the one repositories list. A machine that came to    *)
(* have a second would stop approving and opening in every one of them.    *)
(*                                                                         *)
(* The key is in the operating system's keychain or in a file              *)
(* (machine_keys.MachineKey). At any command the keychain answers, is      *)
(* silent (locked, or failing: it may hold a key and does not say), or is  *)
(* absent (none is seen, as in a session without one). Each command loads  *)
(* the key, and the one that sets a machine up makes a key where there is  *)
(* none. A keychain that answers may still refuse to be written: the file  *)
(* is used then.                                                           *)
(*                                                                         *)
(* OneForEver: a machine whose keychain was never absent works with one    *)
(* key for ever, however often the keychain was silent.                    *)
(* OneHeld: a command run while the keychain answers works with the only   *)
(* key the machine holds; where it holds two, it is refused.               *)
(*                                                                         *)
(* A key given in the environment is used as it is, and is no part here.   *)
(***************************************************************************)
EXTENDS FiniteSets

CONSTANTS
    Keys,       \* the keys a machine could make
    None,       \* no key
    Mutant      \* "none", or the guard a mutant drops

ASSUME NoneIsNoKey == None \notin Keys

VARIABLES
    chain,      \* the key the keychain holds, or None
    file,       \* the key the file holds, or None
    says,       \* what the keychain does now
    made,       \* the keys made so far
    used,       \* ghost: every key a command worked with
    worked,     \* ghost: <<key, the keys held>>, per command while it answered
    gone        \* ghost: whether a command ran with the keychain absent

vars == <<chain, file, says, made, used, worked, gone>>

M(name) == Mutant = name

Says == {"answers", "silent", "absent"}

TypeOK ==
    /\ chain \in Keys \cup {None}
    /\ file \in Keys \cup {None}
    /\ says \in Says
    /\ made \subseteq Keys
    /\ used \subseteq Keys
    /\ worked \subseteq Keys \X SUBSET Keys
    /\ gone \in BOOLEAN

Init ==
    /\ chain = None /\ file = None /\ says \in Says
    /\ made = {} /\ used = {} /\ worked = {} /\ gone = FALSE

Held(c, f) == {c, f} \ {None}

\* The keychain is unlocked, locked, or not there.
Change ==
    /\ says' \in Says
    /\ UNCHANGED <<chain, file, made, used, worked, gone>>

\* What a command finds: a key, "none" where it may make one, or "refused".
Found ==
    IF says = "answers" /\ chain # None
        THEN IF file \in {None, chain} \/ M("differing_unsaid") THEN <<"key", chain>>
             ELSE <<"refused", None>>
    ELSE IF file # None THEN <<"key", file>>
    ELSE IF says = "silent" /\ ~M("silent_is_empty") THEN <<"refused", None>>
    ELSE <<"none", None>>

Work(k, c, f) ==
    /\ used' = used \cup {k}
    /\ worked' = IF says = "answers" THEN worked \cup {<<k, Held(c, f)>>} ELSE worked
    /\ gone' = (gone \/ says = "absent")

\* A command on a machine that has a key.
Use ==
    /\ Found[1] = "key"
    /\ Work(Found[2], chain, file)
    /\ UNCHANGED <<chain, file, says, made>>

\* The setting-up command where there is none: ``written`` is whether the
\* keychain takes the key.
Make(k, written) ==
    /\ Found[1] = "none" /\ k \in Keys \ made
    /\ made' = made \cup {k}
    /\ IF says = "answers" /\ written THEN chain' = k /\ file' = file
                                     ELSE file' = k /\ chain' = chain
    /\ Work(k, chain', file')
    /\ UNCHANGED says

Next == Change \/ Use \/ \E k \in Keys, written \in BOOLEAN: Make(k, written)

Spec == Init /\ [][Next]_vars

OneForEver == ~gone => \A j, k \in used: j = k

OneHeld == \A w \in worked: w[2] = {w[1]}

\* Witnesses: each must be reachable (TLC finds it violated).
\* A machine whose keychain was silent at a command works again.
WitFile == ~(says = "silent" /\ file # None /\ file \in used)
\* A key made with the keychain absent is a second one, and is not used
\* once the keychain answers.
WitTwo == ~(chain # None /\ file # None /\ says = "answers")
\* A silent keychain that holds a key has none made beside it.
WitSilent == ~(says = "silent" /\ chain # None /\ ~gone)
=============================================================================
