--------------------------- MODULE HardwareNames ---------------------------
\* How a hardware description's signals are judged by name
\* (src/mipiti_verify/verifiers/hardware.py), and why a pass means no unjudged
\* value is given to a declared one.
\*
\* A scope is a set of uses of names. A use gives a name nothing (it only reads
\* or declares it), a fixed value, what another name holds, or anything else,
\* and it stands in the text a build compiles under some settings of its
\* conditions. The check reads every use once, whatever condition it stands
\* under. It reads a use as what it is or says it cannot tell, provided the
\* pieces the conditions leave out are whole statements; where one is not, the
\* text a build compiles may mean something else than the text that was read.
\*
\* The check fails on a piece that is not whole, whatever it names. It fails on
\* a use of a declared name it cannot tell, and on one that gives a declared
\* name anything but a fixed value or what another declared name holds, unless a
\* reviewer excused that use. It fails where a declared name is given nothing.
\*
\* Then a build chooses its settings and the design runs. NoneGiven says that
\* after a pass no declared name ever holds a value nobody judged, and
\* EachJudged that every declared name was seen to be given something.

EXTENDS Naturals, FiniteSets

CONSTANTS
    Names,      \* every name in the scope
    Sinks,      \* those declared
    Settings,   \* the settings a build may choose
    Unset,      \* no setting is chosen
    Mutant      \* "none", or the guard the model checker takes away

Words == {"nothing", "fixed", "other", "unread"}

ASSUME NamesAreNames == /\ Sinks \subseteq Names /\ Words \cap Names = {}
                        /\ Settings # {} /\ Unset \notin Settings

VARIABLES
    uses,       \* the uses in scope
    excused,    \* those a reviewer excused
    judged,     \* whether the check has given its verdict
    passed,     \* the verdict
    setting,    \* what the build chose
    bad         \* the names holding a value nobody judged

vars == <<uses, excused, judged, passed, setting, bad>>

Gives == {"nothing", "fixed", "other"} \cup Names
AllUses == [name : Names, gives : Gives, read : Gives \cup {"unread"}, whole : BOOLEAN,
            under : SUBSET Settings]
\* What the reading is held to: a use in a whole piece is read right or not read.
Uses == {u \in AllUses : u.whole => u.read \in {u.gives, "unread"}}

\* The model checker is given scopes of at most two uses in place of these.
Scopes == SUBSET Uses
SmallScopes == {{}} \cup {{u, v} : u \in Uses, v \in Uses}

Init ==
    /\ uses \in Scopes
    /\ excused \in SUBSET uses
    /\ judged = FALSE
    /\ passed = FALSE
    /\ setting = Unset
    /\ bad = {}

Read(u) == Mutant = "one_setting" => \A s \in Settings : s \in u.under

Flagged(u) ==
    /\ Read(u)
    /\ \/ ~u.whole /\ Mutant # "pieces_unchecked"
       \/ /\ u.name \in Sinks /\ u \notin excused
          /\ \/ u.read = "unread" /\ Mutant # "unread_ignored"
             \/ u.read = "other"
             \/ u.read \in Names \ Sinks /\ Mutant # "copy_of_any"

IsSite(u, n) == u.name = n /\ u.read \notin {"nothing", "unread"}

Judge ==
    /\ ~judged
    /\ judged' = TRUE
    /\ passed' = /\ \A u \in uses : ~Flagged(u)
                 /\ (\A n \in Sinks : \E u \in uses : IsSite(u, n)) \/ Mutant = "none_is_enough"
    /\ UNCHANGED <<uses, excused, setting, bad>>

Build(s) ==
    /\ judged /\ setting = Unset
    /\ setting' = s
    /\ UNCHANGED <<uses, excused, judged, passed, bad>>

\* A reviewer who excuses a use says it gives nothing unjudged.
Give(u) ==
    /\ setting \in u.under
    /\ u \notin excused
    /\ u.gives = "other" \/ u.gives \in bad
    /\ bad' = bad \cup {u.name}
    /\ UNCHANGED <<uses, excused, judged, passed, setting>>

Next ==
    \/ Judge
    \/ \E s \in Settings : Build(s)
    \/ \E u \in uses : Give(u)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ uses \in SUBSET Uses
    /\ excused \in SUBSET uses
    /\ judged \in BOOLEAN
    /\ passed \in BOOLEAN
    /\ setting \in Settings \cup {Unset}
    /\ bad \in SUBSET Names

NoneGiven == passed => bad \cap Sinks = {}

EachJudged == passed => \A n \in Sinks : \E u \in uses : IsSite(u, n)

\* Reachable states the check must have, each stated as its denial.
WitCopied == ~(passed /\ \E u \in uses : u.name \in Sinks /\ u.read \in Sinks \ {u.name})
WitFailed == ~(judged /\ ~passed)
WitElsewhere == ~(passed /\ bad # {})
=============================================================================
