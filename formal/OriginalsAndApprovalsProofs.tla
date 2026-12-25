--------------------- MODULE OriginalsAndApprovalsProofs ---------------------
\* Proof of OriginalsAndApprovals.tla's properties for the shipped code
\* (Mutant = "none"), checked by TLAPS (tlapm), for any sets of runs,
\* results, signers, approvers and values. Each is a fact about every state
\* of its space, so it holds whatever any step leaves behind. The mutants
\* are the model checker's.

EXTENDS OriginalsAndApprovals, TLAPS

ASSUME Shipped == Mutant = "none"

USE Shipped DEF M

LEMMA DecryptsLemma ==
    \A s \in ServedSpace : Decrypts(s) => s.cipher = Genuine
BY DEF ServedSpace, Served, Decrypts, Trusted, RunKeyOK, Genuine

LEMMA PassesOnLemma ==
    \A s \in ServedSpace : PassesOn(s) => s.key = [by |-> Own, run |-> Asked]
BY DEF ServedSpace, Served, PassesOn, Trusted, RunKeyOK

LEMMA ProvesLemma ==
    \A i \in StatementSpace, t \in Texts : Proves(i, t) => t = Genuine
BY DEF StatementSpace, Statements, Proves, Genuine

LEMMA GenuineLemma ==
    /\ GenuineServed \in ServedSpace /\ GenuineInner \in StatementSpace
    /\ Genuine \in Texts
BY Domain DEF GenuineServed, GenuineInner, Genuine, ServedSpace, Served, StatementSpace,
              Statements, Texts, RunKeys, Makers

LEMMA GenuineShownLemma == GenuineShown
<1> DEFINE G == [by |-> Own, run |-> Asked]
<1> SUFFICES ASSUME NEW others \in SUBSET RunKeys, NEW first \in BOOLEAN,
                    NEW via \in {"run", "share"}
             PROVE \E k \in Tried(others, first, G) :
                       Shows([GenuineServed EXCEPT !.via = via, !.key = k], GenuineInner)
  BY DEF GenuineShown
<1>1. G \in Tried(others, first, G) BY DEF Tried
<1>2. Shows([GenuineServed EXCEPT !.via = via, !.key = G], GenuineInner)
  BY DEF GenuineServed, GenuineInner, Genuine, Shows, Decrypts, Trusted, RunKeyOK, Proves
<1> QED BY <1>1, <1>2

LEMMA GivesLemma ==
    \A g \in Grants : Gives(g) =>
        /\ g.act \in {"seal", "add"} => g.reviewed = "whole"
        /\ g.act = "share" => g.reviewed # "none"
BY DEF Grants, Standings, Gives, Line

LEMMA AdmitLemma ==
    \A c \in Checks : Runs_(c) => c.by \in c.listed /\ c.over = c.work
<1> SUFFICES ASSUME NEW c \in Checks, Runs_(c) PROVE c.by \in c.listed /\ c.over = c.work
  OBVIOUS
<1>1. c.by \in c.listed BY DEF Runs_
<1>2. \A f \in Fields : c.work[f] = c.over[f] BY DEF Runs_, NotSigned, Fields
<1>3. c.work \in [Fields -> Values] /\ c.over \in [Fields -> Values] BY DEF Checks, Work
<1> QED BY <1>1, <1>2, <1>3

LEMMA DoesLemma ==
    \A c \in Checks : Runs_(c) =>
        Does(c) = [work |-> c.over, added |-> c.added, beside |-> Unset]
BY AdmitLemma DEF Does

LEMMA AnswerLemma ==
    \A p \in PullSpace : \A i \in Places : Takes(p, i) => Answered(p, i) = p[i].work
BY DEF PullSpace, Places, Takes, Answered

LEMMA AddedLemma ==
    \A c \in Checks : c.work.params \in Targets =>
        \A v \in Values : Runs_(c) = Runs_([c EXCEPT !.added = v])
BY DEF Checks, Runs_

LEMMA AddedToLemma ==
    \A c \in Checks : Runs_(c) /\ c.added # Unset => c.over.params \in Targets
<1> SUFFICES ASSUME NEW c \in Checks, Runs_(c), c.added # Unset
             PROVE c.over.params \in Targets
  OBVIOUS
<1>1. c.work.params \in Targets BY DEF Runs_
<1> QED BY <1>1, AdmitLemma

LEMMA FilingLemma ==
    \A f \in FilingSpace : Confirms(f) => f.given = f.at /\ f.approved = f.held
BY DEF FilingSpace, Ties, Confirms

LEMMA ReuseLemma ==
    \A v \in VerdictSpace : Reuses(v) => v.now \in v.reached
<1> SUFFICES ASSUME NEW v \in VerdictSpace, Reuses(v) PROVE v.now \in v.reached
  OBVIOUS
<1>1. v.over \in Answers /\ v.now \in Answers BY DEF VerdictSpace
<1>2. v.over = v.now BY <1>1 DEF Reuses, Answers
<1>3. v.over \in v.reached BY DEF Reuses, VerdictSpace
<1> QED BY <1>2, <1>3

LEMMA ReportLemma ==
    \A r \in ReportSpace :
        Opens(r) => r.by = Own /\ r.on = r.wantRef /\ r.model = r.wantModel
BY DEF ReportSpace, Opens

LEMMA ShowLemma ==
    \A p \in ShowSpace : TakenAsSigned(p) =>
        /\ p.model = p.ofModel
        /\ \A i \in DOMAIN p.signed :
            /\ i \in DOMAIN p.rows
            /\ p.rows[i].check = p.signed[i].check
            /\ p.rows[i].result = p.signed[i].result
        /\ \A i \in DOMAIN p.rows :
            /\ i \in DOMAIN p.signed
            /\ p.rows[i].words # Unset => p.rows[i].words = p.signed[i].words
BY DEF TakenAsSigned

LEMMA CertifyLemma ==
    \A c \in CertSpace : Certifies(c) => c.by = c.asked /\ c.at = c.said
BY DEF CertSpace, Certifies

LEMMA DefaultShownLemma ==
    DefaultPackage \in ShowSpace /\ DefaultCert \in CertSpace /\ DefaultPull \in PullSpace
<1>0. DefaultPull \in PullSpace
  BY Domain DEF DefaultPull, PullSpace
<1>1. NoRows \in [{} -> RowOf]
  BY DEF NoRows
<1>2. NoRows \in RowLists
  BY <1>1 DEF RowLists
<1>3. DefaultPackage \in ShowSpace
  BY <1>2, Domain DEF DefaultPackage, ShowSpace
<1>4. DefaultCert \in CertSpace
  BY Domain DEF DefaultCert, OwnRepo, CertSpace, Repos
<1> QED BY <1>0, <1>3, <1>4

LEMMA DefaultServedLemma == DefaultVerdict \in VerdictSpace /\ DefaultReport \in ReportSpace
<1>1. DefaultVerdict \in VerdictSpace
  BY Domain DEF DefaultVerdict, UnsetAnswer, VerdictSpace, Answers
<1>2. DefaultReport \in ReportSpace
  BY Domain DEF DefaultReport, ReportSpace, Makers
<1> QED BY <1>1, <1>2

LEMMA DefaultLemma ==
    DefaultGrant \in Grants /\ DefaultCheck \in Checks /\ DefaultFiling \in FilingSpace
<1>1. DefaultGrant \in Grants /\ DefaultCheck \in Checks
  BY Domain DEF DefaultGrant, DefaultCheck, Grants, Standings, Checks, Work
<1>2. DefaultFiling \in FilingSpace
  BY Domain DEF DefaultFiling, UnsetTie, FilingSpace, Ties, Makers
<1> QED BY <1>1, <1>2

Inv ==
    /\ TypeOK
    /\ OnlyAskedDecrypted /\ OnlyRunKeyPassedOn /\ ProvenAlone /\ ShownIsSigned
    /\ GenuineShown /\ OnlyListedGiven /\ OnlyApprovedRuns /\ AddedOnlyToTargets
    /\ AddedDecidesNothing /\ ConfirmedAsApproved /\ OnlyReachedReused /\ OnlyAskedReportOpened
    /\ ShownAsSigned /\ HostSpeaks /\ OnlyApprovedDone /\ AnsweredAsAsked

LEMMA ShownGives ==
    TypeOK => ShownAsSigned /\ HostSpeaks /\ OnlyApprovedDone /\ AnsweredAsAsked
BY ShowLemma, CertifyLemma, DoesLemma, AnswerLemma
   DEF TypeOK, ShownAsSigned, HostSpeaks, OnlyApprovedDone, AnsweredAsAsked

LEMMA TypeGives == TypeOK => Inv
BY DecryptsLemma, PassesOnLemma, ProvesLemma, GenuineShownLemma, GivesLemma, AdmitLemma,
   AddedLemma, AddedToLemma, FilingLemma, ReuseLemma, ReportLemma, ShownGives
   DEF Inv, TypeOK, OnlyAskedDecrypted, OnlyRunKeyPassedOn, ProvenAlone, ShownIsSigned,
       Shows, OnlyListedGiven, OnlyApprovedRuns, AddedOnlyToTargets,
       AddedDecidesNothing, ConfirmedAsApproved, OnlyReachedReused, OnlyAskedReportOpened

LEMMA StepLemma == TypeOK /\ [Next]_vars => TypeOK'
BY DEF TypeOK, Next, vars

LEMMA ReadInit == Init_read => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma
   DEF Init_read, NoVerdictNorReport, NothingShown, TypeOK, ServedSpace, Served
LEMMA ProveInit == Init_prove => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_prove, NoVerdictNorReport, NothingShown, TypeOK
LEMMA GiveInit == Init_give => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_give, NothingRead, NoVerdictNorReport, NothingShown, TypeOK
LEMMA AdmitInit == Init_admit => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_admit, NothingRead, NoVerdictNorReport, NothingShown, TypeOK
LEMMA FileInit == Init_file => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_file, NothingRead, NoVerdictNorReport, NothingShown, TypeOK
LEMMA ReuseInit == Init_reuse => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_reuse, NothingRead, NothingShown, TypeOK
LEMMA ReportInit == Init_report => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_report, NothingRead, NothingShown, TypeOK
LEMMA ShowInit == Init_show => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_show, NothingRead, TypeOK
LEMMA CertifyInit == Init_certify => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_certify, NothingRead, TypeOK
LEMMA AnswerInit == Init_answer => TypeOK
BY DefaultLemma, DefaultServedLemma, DefaultShownLemma, GenuineLemma
   DEF Init_answer, NothingRead, TypeOK

THEOREM ReadSafety == Spec_read => []Inv
BY ReadInit, StepLemma, TypeGives, PTL DEF Spec_read
THEOREM ProveSafety == Spec_prove => []Inv
BY ProveInit, StepLemma, TypeGives, PTL DEF Spec_prove
THEOREM GiveSafety == Spec_give => []Inv
BY GiveInit, StepLemma, TypeGives, PTL DEF Spec_give
THEOREM AdmitSafety == Spec_admit => []Inv
BY AdmitInit, StepLemma, TypeGives, PTL DEF Spec_admit
THEOREM FileSafety == Spec_file => []Inv
BY FileInit, StepLemma, TypeGives, PTL DEF Spec_file
THEOREM ReuseSafety == Spec_reuse => []Inv
BY ReuseInit, StepLemma, TypeGives, PTL DEF Spec_reuse
THEOREM ReportSafety == Spec_report => []Inv
BY ReportInit, StepLemma, TypeGives, PTL DEF Spec_report
THEOREM ShowSafety == Spec_show => []Inv
BY ShowInit, StepLemma, TypeGives, PTL DEF Spec_show
THEOREM CertifySafety == Spec_certify => []Inv
BY CertifyInit, StepLemma, TypeGives, PTL DEF Spec_certify
THEOREM AnswerSafety == Spec_answer => []Inv
BY AnswerInit, StepLemma, TypeGives, PTL DEF Spec_answer
=============================================================================
