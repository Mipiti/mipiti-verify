------------------------ MODULE OriginalsAndApprovals ------------------------
(***************************************************************************)
(* What a reader of encrypted originals is shown, who is given access to   *)
(* them, and which checks CI runs. The server is the threat: it stores and *)
(* serves everything here, may exchange or make any of it, and knows every *)
(* reader's public key. It holds no signing key of the repository's CI, no *)
(* reader's private key and no approver's key.                             *)
(*                                                                         *)
(* Five views, each its own specification over one variable:               *)
(*                                                                         *)
(*  - read: one result's original as `reading.open_sealed_run` opens it:   *)
(*    the outer signature over the run's rows, the run key it commits to   *)
(*    (or a shared result's own key), the ciphertext it names, then the    *)
(*    inner signature found with the text;                                 *)
(*  - prove: that inner signature alone, over any text                     *)
(*    (`reading.inner_statement`, `originals.check_text`);                 *)
(*  - give: who a run key or a shared result is locked to (`Seal`,         *)
(*    `readers add`, `share`);                                             *)
(*  - admit: whether CI runs a check it is served (`Checkout.admit`);      *)
(*  - file: whether an audit says evidence is filed as it was approved     *)
(*    (`evidence_ties.check`, `approvals.tie_problem`).                    *)
(*                                                                         *)
(* Who made a thing is the ground truth (`by`); what it says it is of (a   *)
(* run, a result) is written by its maker. A signature verifies under a    *)
(* key iff that key's holder made it over exactly that content. The        *)
(* properties speak of the ground truth.                                   *)
(*                                                                         *)
(* `Mutant` names a guard a regression drops ("none" for the shipped       *)
(* code); each must break the property it guards, which CI checks.         *)
(* `check_originals_and_approvals.py` drives the shipped functions through *)
(* every state below. `OriginalsAndApprovalsProofs.tla` proves the         *)
(* properties for any sets of runs, results, signers and approvers.        *)
(***************************************************************************)
EXTENDS FiniteSets

CONSTANTS
    Runs,       \* a model's runs, each at its commit
    Results,    \* a run's results
    Signers,    \* who can sign: repositories' CI, or keys
    Own,        \* the signer the reader expects
    NoOne,      \* nobody: a signature that verifies as no signer's
    Asked,      \* the run the reader asked for
    Wanted,     \* the result they are shown
    Approvers,  \* the keys approvals are made with
    Values,     \* what a field of a check may say
    Unset,      \* what the server adds to a check, where it adds nothing
    Mutant

ASSUME Domain ==
    /\ Own \in Signers /\ NoOne \notin Signers /\ NoOne \notin Approvers
    /\ Asked \in Runs /\ Wanted \in Results /\ Unset \in Values

M(name) == Mutant = name

Makers == Signers \cup {NoOne}
\* A text: whose CI wrote it (the server's own: NoOne), for which result.
Texts == [by : Makers, run : Runs, res : Results]
RunKeys == [by : Makers, run : Runs]
Genuine == [by |-> Own, run |-> Asked, res |-> Wanted]

(***************************************************************************)
(* Reading.                                                                *)
(***************************************************************************)
\* What is served for the wanted result of the run asked for. The rows Own
\* signed name what Own encrypted; anyone else's name whatever they like.
Served == [
    outBy  : Makers,           \* who signed the rows
    outRun : Runs,             \* the run they are of
    commit : RunKeys,          \* the run key they commit to
    named  : Texts,            \* the ciphertext they name
    via    : {"run", "share"}, \* the reader holds the run key, or a result's
    key    : RunKeys,          \* the run whose key is locked to the reader
    cipher : Texts             \* the ciphertext served
]
ServedSpace == {s \in Served : s.outBy = Own =>
    /\ s.commit = [by |-> Own, run |-> s.outRun]
    /\ s.named = [by |-> Own, run |-> s.outRun, res |-> Wanted]}

\* The rows are the reader's own CI's, of the run asked for.
Trusted(s) ==
    /\ s.outBy = Own \/ (s.outBy \in Signers
                         /\ (M("signer_unchecked") \/ M("no_signature_binds")))
    /\ s.outRun = Asked \/ M("run_unchecked")
RunKeyOK(s) == s.via = "run" /\ (s.key = s.commit \/ M("commitment_unchecked"))
Decrypts(s) ==
    /\ Trusted(s)
    /\ s.via = "share" \/ RunKeyOK(s)
    /\ s.cipher = s.named \/ M("hash_unchecked")
    /\ s.cipher.by = s.key.by /\ s.cipher.run = s.key.run
\* The run key a reader would lock to someone else.
PassesOn(s) == Trusted(s) /\ RunKeyOK(s)

\* An inner signature: who made it, and the run, result and text it names.
Statements == [by : Makers, run : Runs, res : Results, text : Texts]
StatementSpace == {i \in Statements : i.by = Own =>
    i.text = [by |-> Own, run |-> i.run, res |-> i.res]}

Proves(i, t) ==
    \/ M("inner_unchecked")
    \/ /\ i.by = Own \/ (i.by \in Signers
                         /\ (M("inner_signer_unchecked") \/ M("no_signature_binds")))
       /\ i.run = Asked \/ M("inner_run_unchecked")
       /\ i.res = Wanted \/ M("inner_result_unchecked")
       /\ i.text = t \/ M("inner_text_unchecked")

Shows(s, i) == Decrypts(s) /\ Proves(i, s.cipher)

(***************************************************************************)
(* Giving access. A repository's list has a line for whole runs, one for   *)
(* shared results only, or none, in the version that was reviewed (the     *)
(* run's commit when CI seals, the default branch otherwise) and in the    *)
(* working tree of whoever gives it.                                       *)
(***************************************************************************)
Standings == {"whole", "results", "none"}
Grants == [act : {"seal", "add", "share"}, reviewed : Standings, working : Standings]

Line(g) == IF g.act # "seal" /\ M("list_from_working_tree") THEN g.working ELSE g.reviewed
Gives(g) ==
    CASE g.act = "seal"  -> Line(g) = "whole"
                            \/ (M("seal_results_only") /\ Line(g) = "results")
      [] g.act = "add"   -> Line(g) = "whole"
                            \/ (M("add_results_only") /\ Line(g) = "results")
      [] g.act = "share" -> Line(g) # "none" \/ M("share_unlisted")

(***************************************************************************)
(* Admitting a check. Its work is the model, type, parameters and          *)
(* description, and what its approval says it is evidence for: a subject   *)
(* and that subject's text. `added` is what the server says beside it: the *)
(* parameters it fills in, and where it files the check now.               *)
(***************************************************************************)
Fields == {"model", "type", "params", "description", "subject", "text"}
Work == [Fields -> Values]
Checks == [work : Work, added : Values, by : Approvers \cup {NoOne}, over : Work,
           listed : SUBSET Approvers]

NotSigned == [model |-> "model_not_signed", type |-> "type_not_signed",
              params |-> "params_not_signed", description |-> "description_not_signed",
              subject |-> "subject_not_signed", text |-> "text_not_signed"]
Runs_(c) ==
    \/ M("unapproved_runs")
    \/ /\ c.by \in c.listed \/ (M("approver_unlisted") /\ c.by \in Approvers)
       /\ \A f \in Fields : c.work[f] = c.over[f] \/ M(NotSigned[f])
       /\ M("added_is_signed") => c.added = Unset

(***************************************************************************)
(* Filing evidence. A package files a check, whose own fields are `held`,  *)
(* at a subject with its text now. A run signed a row for that check: its  *)
(* fields, whether it ran, and what the approval beside it says it is for. *)
(* `given` and `approved` are the ground truth: what a listed approver     *)
(* approved and for what, which a run of the reader's own CI that ran it   *)
(* had checked (OnlyApprovedRuns). Another's row says anything.            *)
(***************************************************************************)
Ties == [subject : Values, text : Values]
FilingSpace ==
    {f \in [at : Ties, held : Values, by : Makers, ran : BOOLEAN, row : Values,
            said : Ties, given : Ties, approved : Values] :
        f.by = Own /\ f.ran => f.said = f.given /\ f.row = f.approved}

Confirms(f) ==
    /\ f.by = Own \/ M("row_signer_unchecked")
    /\ f.ran \/ M("not_run_counts")
    /\ f.row = f.held \/ M("another_check_counts")
    /\ f.said.subject = f.at.subject \/ M("subject_not_compared")
    /\ f.said.text = f.at.text \/ M("text_not_compared")

(***************************************************************************)
(* The specifications: no step changes what was received.                  *)
(***************************************************************************)
VARIABLES served, inner, text, grant, check, filing
vars == <<served, inner, text, grant, check, filing>>

GenuineServed == [outBy |-> Own, outRun |-> Asked, commit |-> [by |-> Own, run |-> Asked],
                  named |-> Genuine, via |-> "run", key |-> [by |-> Own, run |-> Asked],
                  cipher |-> Genuine]
GenuineInner == [by |-> Own, run |-> Asked, res |-> Wanted, text |-> Genuine]
DefaultGrant == [act |-> "seal", reviewed |-> "whole", working |-> "whole"]
DefaultCheck == [work |-> [f \in Fields |-> Unset], added |-> Unset, by |-> NoOne,
                 over |-> [f \in Fields |-> Unset], listed |-> {}]
UnsetTie == [subject |-> Unset, text |-> Unset]
DefaultFiling == [at |-> UnsetTie, held |-> Unset, by |-> Own, ran |-> TRUE, row |-> Unset,
                  said |-> UnsetTie, given |-> UnsetTie, approved |-> Unset]

Init_read ==
    /\ served \in ServedSpace /\ inner \in StatementSpace /\ text = served.cipher
    /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
Init_prove ==
    /\ served = GenuineServed /\ inner \in StatementSpace /\ text \in Texts
    /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
Init_give ==
    /\ served = GenuineServed /\ inner = GenuineInner /\ text = Genuine
    /\ grant \in Grants /\ check = DefaultCheck /\ filing = DefaultFiling
Init_admit ==
    /\ served = GenuineServed /\ inner = GenuineInner /\ text = Genuine
    /\ grant = DefaultGrant /\ check \in Checks /\ filing = DefaultFiling
Init_file ==
    /\ served = GenuineServed /\ inner = GenuineInner /\ text = Genuine
    /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing \in FilingSpace
Next == UNCHANGED vars

Spec_read  == Init_read  /\ [][Next]_vars
Spec_prove == Init_prove /\ [][Next]_vars
Spec_give  == Init_give  /\ [][Next]_vars
Spec_admit == Init_admit /\ [][Next]_vars
Spec_file  == Init_file  /\ [][Next]_vars

TypeOK ==
    /\ served \in ServedSpace /\ inner \in StatementSpace /\ text \in Texts
    /\ grant \in Grants /\ check \in Checks /\ filing \in FilingSpace

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
\* Nothing is decrypted but the ciphertext the reader's own CI made for that
\* result of that run.
OnlyAskedDecrypted == Decrypts(served) => served.cipher = Genuine
\* A key passed on to another reader is that run's own.
OnlyRunKeyPassedOn == PassesOn(served) => served.key = [by |-> Own, run |-> Asked]
\* The inner signature proves a text by itself, whatever it came with.
ProvenAlone == Proves(inner, text) => text = Genuine
\* What is shown is the text the reader's own CI signed. Either signature
\* gives it: only with neither bound to the signer is it lost.
ShownIsSigned == Shows(served, inner) => served.cipher = Genuine
\* What CI made is shown.
GenuineShown == Shows(GenuineServed, GenuineInner)

\* Whoever is given a whole run is listed for whole runs where it was
\* reviewed; whoever is shown chosen results is listed there, either way.
OnlyListedGiven ==
    Gives(grant) => /\ grant.act \in {"seal", "add"} => grant.reviewed = "whole"
                    /\ grant.act = "share" => grant.reviewed # "none"

\* CI runs only the work a key the repository lists approved, all of it.
OnlyApprovedRuns ==
    Runs_(check) => check.by \in check.listed /\ check.over = check.work
\* What the server adds decides nothing.
AddedDecidesNothing ==
    \A v \in Values : Runs_(check) = Runs_([check EXCEPT !.added = v])

\* Evidence said to be filed as it was approved is that check, approved for
\* that subject with the text the subject has now.
ConfirmedAsApproved ==
    Confirms(filing) => filing.given = filing.at /\ filing.approved = filing.held

(***************************************************************************)
(* Witnesses: each must be reachable (TLC finds it violated).              *)
(***************************************************************************)
\* A shared result is shown to one who holds no run key.
WitSharedShown == ~(Shows(served, inner) /\ served.via = "share")
\* A ciphertext the server made would open with a key it locked to a reader.
WitForgedOpens == ~(served.cipher.by = NoOne /\ served.key.by = NoOne
                    /\ served.cipher.run = served.key.run)
\* Results are shared with one who is given no whole run.
WitResultsOnly == ~(Gives(grant) /\ grant.reviewed = "results")
\* An approved check runs.
WitRuns == ~Runs_(check)
\* A check approved by a key since removed does not run.
WitRemoved == ~(check.by \in Approvers /\ check.over = check.work /\ ~Runs_(check))
\* Evidence is confirmed; and evidence that ran as approved, moved to another
\* subject since, is not.
WitConfirmed == ~Confirms(filing)
WitMoved == ~(filing.by = Own /\ filing.ran /\ filing.row = filing.held
              /\ filing.given.subject # filing.at.subject)
=============================================================================
