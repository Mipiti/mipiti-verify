------------------------ MODULE OriginalsAndApprovals ------------------------
(***************************************************************************)
(* What a reader of encrypted originals is shown, who is given access to   *)
(* them, and which checks CI runs. The server is the threat: it stores and *)
(* serves everything here, may exchange or make any of it, and knows every *)
(* reader's public key. It holds no signing key of the repository's CI, no *)
(* reader's private key and no approver's key.                             *)
(*                                                                         *)
(* Ten views, each its own specification over one variable:                *)
(*                                                                         *)
(*  - read: one result's original as `reading.open_sealed_run` opens it:   *)
(*    the outer signature over the run's rows, the run key it commits to   *)
(*    (or a shared result's own key), the ciphertext it names, then the    *)
(*    inner signature found with the text;                                 *)
(*  - prove: that inner signature alone, over any text                     *)
(*    (`reading.inner_statement`, `originals.check_text`);                 *)
(*  - give: who a run key or a shared result is locked to (`Seal`,         *)
(*    `readers add`, `share`);                                             *)
(*  - admit: whether CI runs a check it is served, and what it then does   *)
(*    (`Checkout.admit`);                                                  *)
(*  - answer: which check a signed row's result is of (`Runner._run_tier`);*)
(*  - file: whether an audit says evidence is filed as it was approved     *)
(*    (`evidence_ties.check`, `approvals.tie_problem`);                    *)
(*  - reuse: whether CI takes a verdict the server kept instead of judging *)
(*    again (`Runner._own_verdict`);                                       *)
(*  - report: whether a report of the code a model has not seen is opened  *)
(*    as CI's (`seen_locations.as_reported`, `signature_problem`);         *)
(*  - show: whether what an audit package shows of a run is taken for what *)
(*    the run signed (`evidence_ties.shown_problem`);                      *)
(*  - certify: whether a certificate shows that a repository's own CI      *)
(*    signed at a commit (`seen_locations.certificate_problem`).           *)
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
    Targets,    \* the parameters that name a text the server holds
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

\* A reader may be served several keys locked to them: the genuine one and
\* any others, which a server, or anyone CI's credential reaches, may add.
\* The keys tried, where the others come first or last.
Tried(others, first, genuine) ==
    IF M("first_lock_only") /\ first /\ others # {} THEN others ELSE others \cup {genuine}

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
(* and that subject's text. `added` is what the server fills in: the text  *)
(* a target names. A check that names none reads the repository's own      *)
(* files, and a text added to it would be judged in their place. `beside`  *)
(* is whatever else is served with it: its id, its repository, an earlier  *)
(* fingerprint, a component's path. None of it is approved, so none of it  *)
(* may be part of what CI then does.                                       *)
(***************************************************************************)
Fields == {"model", "type", "params", "description", "subject", "text"}
Work == [Fields -> Values]
Checks == [work : Work, added : Values, beside : Values, by : Approvers \cup {NoOne},
           over : Work, listed : SUBSET Approvers]

NotSigned == [model |-> "model_not_signed", type |-> "type_not_signed",
              params |-> "params_not_signed", description |-> "description_not_signed",
              subject |-> "subject_not_signed", text |-> "text_not_signed"]
Runs_(c) ==
    \/ M("unapproved_runs")
    \/ /\ c.by \in c.listed \/ (M("approver_unlisted") /\ c.by \in Approvers)
       /\ \A f \in Fields : c.work[f] = c.over[f] \/ M(NotSigned[f])
       /\ c.added = Unset \/ c.work.params \in Targets \/ M("added_anywhere")
       /\ M("added_is_signed") => c.added = Unset
\* What CI does for a check it runs: its work, with the text of its target.
Does(c) == [work |-> c.work, added |-> c.added,
            beside |-> IF M("beside_read") THEN c.beside ELSE Unset]

(***************************************************************************)
(* Answering what was asked. A run is served checks one after another, in  *)
(* one tier and then the other, each with an id, and signs a row for each  *)
(* it takes: the check as it was served, and how it ended. It keeps the    *)
(* check an id names, and answers by id: `Answered` is the work a row's    *)
(* result is of. A second check under an id already served is not taken.   *)
(***************************************************************************)
Places == {"first", "second"}
PullSpace == [Places -> [id : Values, work : Values]]
Takes(p, i) ==
    \/ i = "first" \/ p["second"].id # p["first"].id
    \/ p["second"].work = p["first"].work
    \/ M("id_twice")
Answered(p, i) == IF p["second"].id = p[i].id /\ Takes(p, "second")
                  THEN p["second"].work ELSE p[i].work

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
(* Reusing a verdict. CI asks about a check over the evidence it has now.  *)
(* The server serves an answer it says CI reached, with a fingerprint `by` *)
(* made over `over`: CI alone holds the key that makes one, and makes one  *)
(* only over an answer it reached. `said` is the whole answer: how it      *)
(* ended, over how many judgments, its words, and the original it names,   *)
(* which CI signs again. `reached` is the ground truth.                    *)
(***************************************************************************)
Answers == [evidence : Values, check : Values, said : Values]
VerdictSpace ==
    {v \in [by : {Own, NoOne}, over : Answers, now : Answers, reached : SUBSET Answers] :
        v.by = Own => v.over \in v.reached}
\* `now` is the evidence and the check at hand, and the answer as served.
Reuses(v) ==
    /\ v.by = Own \/ M("print_unkeyed")
    /\ v.over.evidence = v.now.evidence \/ M("evidence_not_in_print")
    /\ v.over.check = v.now.check \/ M("check_not_in_print")
    /\ v.over.said = v.now.said \/ M("answer_not_in_print")

(***************************************************************************)
(* Opening a report. A reader asks for the report of their repository on a *)
(* ref, for a model. The body served says which repository, ref and model  *)
(* it is of; whoever signed it wrote that. The certificate says what is    *)
(* true: whose CI signed (`by`) and on which ref it ran (`on`).            *)
(***************************************************************************)
ReportSpace == [by : Makers, on : Values, repo : Signers, ref : Values, model : Values,
                wantRef : Values, wantModel : Values]
Opens(r) ==
    /\ r.by = r.repo \/ (M("report_signer_unchecked") /\ r.by \in Signers)
    /\ r.on = r.ref \/ M("report_ref_uncertified")
    /\ r.repo = Own \/ M("report_repo_not_asked")
    /\ r.ref = r.wantRef \/ M("report_ref_not_asked")
    /\ r.model = r.wantModel \/ M("report_model_not_asked")

(***************************************************************************)
(* Showing a run. A package carries the statement a run signed, verified,  *)
(* and beside it the server's own copy: whose model the run is of, and its *)
(* rows in order. A row says which check it is of, how that ended, and     *)
(* words: any other field, each compared by itself, which a package may    *)
(* leave out (Unset).                                                      *)
(***************************************************************************)
RowOf == [check : Values, result : Values, words : Values]
RowLists == UNION {[S -> RowOf] : S \in {{}, {"first"}, {"first", "second"}}}
ShowSpace == [model : Values, rows : RowLists, ofModel : Values, signed : RowLists]

TakenAsSigned(p) ==
    /\ p.model = p.ofModel \/ M("shown_model_unchecked")
    /\ DOMAIN p.rows = DOMAIN p.signed \/ M("shown_count_unchecked")
    /\ \A i \in DOMAIN p.rows \cap DOMAIN p.signed :
        /\ p.rows[i].check = p.signed[i].check \/ M("shown_check_unchecked")
        /\ p.rows[i].result = p.signed[i].result \/ M("shown_result_unchecked")
        /\ p.rows[i].words \in {Unset, p.signed[i].words} \/ M("shown_words_unchecked")

(***************************************************************************)
(* Reading a certificate. A certificate authority copies what a CI service *)
(* says of a job: the repository and the commit. A service speaks the      *)
(* truth of the repositories it hosts, and repeats whatever its own user   *)
(* told it of any other. `by` and `at` are the ground truth: the           *)
(* repository whose job signed, and its commit. `asked` and `said` are the *)
(* repository the reader asks about and the commit the statement gives.    *)
(***************************************************************************)
Repos == [host : Values, name : Values]
CertSpace ==
    {c \in [issuer : Values, repo : Repos, commit : Values, by : Repos, at : Values,
            asked : Repos, said : Values] :
        c.issuer = c.repo.host =>
            c.by = c.repo /\ (c.commit # Unset => c.at = c.commit)}

Certifies(c) ==
    /\ c.repo = c.asked \/ M("cert_repo_not_asked")
    /\ c.issuer = c.repo.host \/ M("cert_issuer_unchecked")
    /\ c.commit # Unset \/ M("cert_commit_absent")
    /\ c.commit = c.said \/ M("cert_commit_not_said")

(***************************************************************************)
(* The specifications: no step changes what was received.                  *)
(***************************************************************************)
VARIABLES served, inner, text, grant, check, filing, verdict, report, package, cert, pull
vars == <<served, inner, text, grant, check, filing, verdict, report, package, cert, pull>>

GenuineServed == [outBy |-> Own, outRun |-> Asked, commit |-> [by |-> Own, run |-> Asked],
                  named |-> Genuine, via |-> "run", key |-> [by |-> Own, run |-> Asked],
                  cipher |-> Genuine]
GenuineInner == [by |-> Own, run |-> Asked, res |-> Wanted, text |-> Genuine]
DefaultGrant == [act |-> "seal", reviewed |-> "whole", working |-> "whole"]
DefaultCheck == [work |-> [f \in Fields |-> Unset], added |-> Unset, beside |-> Unset,
                 by |-> NoOne, over |-> [f \in Fields |-> Unset], listed |-> {}]
UnsetTie == [subject |-> Unset, text |-> Unset]
DefaultFiling == [at |-> UnsetTie, held |-> Unset, by |-> Own, ran |-> TRUE, row |-> Unset,
                  said |-> UnsetTie, given |-> UnsetTie, approved |-> Unset]

UnsetAnswer == [evidence |-> Unset, check |-> Unset, said |-> Unset]
DefaultVerdict == [by |-> NoOne, over |-> UnsetAnswer, now |-> UnsetAnswer, reached |-> {}]
DefaultReport == [by |-> Own, on |-> Unset, repo |-> Own, ref |-> Unset, model |-> Unset,
                  wantRef |-> Unset, wantModel |-> Unset]
NoRows == [i \in {} |-> [check |-> Unset, result |-> Unset, words |-> Unset]]
DefaultPackage == [model |-> Unset, rows |-> NoRows, ofModel |-> Unset, signed |-> NoRows]
OwnRepo == [host |-> Unset, name |-> Unset]
DefaultCert == [issuer |-> Unset, repo |-> OwnRepo, commit |-> Unset, by |-> OwnRepo,
                at |-> Unset, asked |-> OwnRepo, said |-> Unset]
DefaultPull == [i \in Places |-> [id |-> Unset, work |-> Unset]]
NothingShown == package = DefaultPackage /\ cert = DefaultCert /\ pull = DefaultPull
NoVerdictNorReport == verdict = DefaultVerdict /\ report = DefaultReport /\ NothingShown
NothingRead == served = GenuineServed /\ inner = GenuineInner /\ text = Genuine

Init_read ==
    /\ served \in ServedSpace /\ inner \in StatementSpace /\ text = served.cipher
    /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
    /\ NoVerdictNorReport
Init_prove ==
    /\ served = GenuineServed /\ inner \in StatementSpace /\ text \in Texts
    /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
    /\ NoVerdictNorReport
Init_give ==
    /\ NothingRead /\ NoVerdictNorReport
    /\ grant \in Grants /\ check = DefaultCheck /\ filing = DefaultFiling
Init_admit ==
    /\ NothingRead /\ NoVerdictNorReport
    /\ grant = DefaultGrant /\ check \in Checks /\ filing = DefaultFiling
Init_file ==
    /\ NothingRead /\ NoVerdictNorReport
    /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing \in FilingSpace
Init_reuse ==
    /\ NothingRead /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
    /\ verdict \in VerdictSpace /\ report = DefaultReport /\ NothingShown
Init_report ==
    /\ NothingRead /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
    /\ verdict = DefaultVerdict /\ report \in ReportSpace /\ NothingShown
Init_show ==
    /\ NothingRead /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
    /\ verdict = DefaultVerdict /\ report = DefaultReport
    /\ package \in ShowSpace /\ cert = DefaultCert /\ pull = DefaultPull
Init_certify ==
    /\ NothingRead /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
    /\ verdict = DefaultVerdict /\ report = DefaultReport
    /\ package = DefaultPackage /\ cert \in CertSpace /\ pull = DefaultPull
Init_answer ==
    /\ NothingRead /\ grant = DefaultGrant /\ check = DefaultCheck /\ filing = DefaultFiling
    /\ verdict = DefaultVerdict /\ report = DefaultReport
    /\ package = DefaultPackage /\ cert = DefaultCert /\ pull \in PullSpace
Next == UNCHANGED vars

Spec_read  == Init_read  /\ [][Next]_vars
Spec_prove == Init_prove /\ [][Next]_vars
Spec_give  == Init_give  /\ [][Next]_vars
Spec_admit == Init_admit /\ [][Next]_vars
Spec_file  == Init_file  /\ [][Next]_vars
Spec_reuse == Init_reuse /\ [][Next]_vars
Spec_report == Init_report /\ [][Next]_vars
Spec_show == Init_show /\ [][Next]_vars
Spec_certify == Init_certify /\ [][Next]_vars
Spec_answer == Init_answer /\ [][Next]_vars

TypeOK ==
    /\ served \in ServedSpace /\ inner \in StatementSpace /\ text \in Texts
    /\ grant \in Grants /\ check \in Checks /\ filing \in FilingSpace
    /\ verdict \in VerdictSpace /\ report \in ReportSpace
    /\ package \in ShowSpace /\ cert \in CertSpace /\ pull \in PullSpace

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
\* What CI made is shown, by the run's key or a shared result's, whatever
\* other keys were locked to the same reader, before it or after.
GenuineShown ==
    \A others \in SUBSET RunKeys, first \in BOOLEAN, via \in {"run", "share"} :
        \E k \in Tried(others, first, [by |-> Own, run |-> Asked]) :
            Shows([GenuineServed EXCEPT !.via = via, !.key = k], GenuineInner)

\* Whoever is given a whole run is listed for whole runs where it was
\* reviewed; whoever is shown chosen results is listed there, either way.
OnlyListedGiven ==
    Gives(grant) => /\ grant.act \in {"seal", "add"} => grant.reviewed = "whole"
                    /\ grant.act = "share" => grant.reviewed # "none"

\* CI runs only the work a key the repository lists approved, all of it.
OnlyApprovedRuns ==
    Runs_(check) => check.by \in check.listed /\ check.over = check.work
\* What it then does is that work and no more: nothing served beside it.
OnlyApprovedDone ==
    Runs_(check) => Does(check) = [work |-> check.over, added |-> check.added, beside |-> Unset]
\* A row's result is of the check the row names, whatever else was served.
AnsweredAsAsked == \A i \in Places : Takes(pull, i) => Answered(pull, i) = pull[i].work
\* The server adds a text only to a check whose approver named that text.
AddedOnlyToTargets ==
    Runs_(check) /\ check.added # Unset => check.over.params \in Targets
\* There, what it adds decides nothing about whether the check runs.
AddedDecidesNothing ==
    check.work.params \in Targets =>
        \A v \in Values : Runs_(check) = Runs_([check EXCEPT !.added = v])

\* Evidence said to be filed as it was approved is that check, approved for
\* that subject with the text the subject has now.
ConfirmedAsApproved ==
    Confirms(filing) => filing.given = filing.at /\ filing.approved = filing.held

\* A verdict taken without judging again is one CI reached: that answer, for
\* that check, over that evidence.
OnlyReachedReused == Reuses(verdict) => verdict.now \in verdict.reached

\* A report opened as CI's was made by the reader's own repository's CI, on
\* the ref they asked about, for the model they asked about.
OnlyAskedReportOpened ==
    Opens(report) => /\ report.by = Own /\ report.on = report.wantRef
                     /\ report.model = report.wantModel

\* What a reader takes from a package is the run its signer performed: every
\* result signed is there as it ended, nothing else is, and no words are put
\* in its mouth.
ShownAsSigned ==
    TakenAsSigned(package) =>
        /\ package.model = package.ofModel
        /\ \A i \in DOMAIN package.signed :
            /\ i \in DOMAIN package.rows
            /\ package.rows[i].check = package.signed[i].check
            /\ package.rows[i].result = package.signed[i].result
        /\ \A i \in DOMAIN package.rows :
            /\ i \in DOMAIN package.signed
            /\ package.rows[i].words # Unset =>
                package.rows[i].words = package.signed[i].words

\* A certificate taken for a repository's is of a job of that repository, at
\* the commit its statement gives.
HostSpeaks == Certifies(cert) => cert.by = cert.asked /\ cert.at = cert.said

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
\* An approved check the server filled in runs.
WitFilledIn == ~(Runs_(check) /\ check.added # Unset)
\* A check approved by a key since removed does not run.
WitRemoved == ~(check.by \in Approvers /\ check.over = check.work /\ ~Runs_(check))
\* Two checks of two ids are both taken; and one served twice is.
WitBothTaken == ~(Takes(pull, "second") /\ pull["second"].work # pull["first"].work)
WitTwiceTaken == ~(Takes(pull, "second") /\ pull["second"] = pull["first"])
\* Evidence is confirmed; and evidence that ran as approved, moved to another
\* subject since, is not.
WitConfirmed == ~Confirms(filing)
WitMoved == ~(filing.by = Own /\ filing.ran /\ filing.row = filing.held
              /\ filing.given.subject # filing.at.subject)
\* A verdict is reused; and one CI reached is judged again once the evidence
\* moves.
WitReused == ~Reuses(verdict)
WitJudgedAgain == ~(verdict.by = Own /\ verdict.over.evidence # verdict.now.evidence)
\* A report is opened.
WitOpened == ~Opens(report)
\* A run is taken with its rows; and one whose words the package left out.
WitTaken == ~(TakenAsSigned(package) /\ DOMAIN package.rows = {"first", "second"})
WitWordless ==
    ~(TakenAsSigned(package) /\ \E i \in DOMAIN package.rows :
        package.rows[i].words # package.signed[i].words)
\* A certificate is taken; and one whose issuer is told of another's
\* repository exists, naming the repository asked about.
WitCertified == ~Certifies(cert)
WitClaimed == ~(cert.repo = cert.asked /\ cert.by # cert.asked)
=============================================================================
