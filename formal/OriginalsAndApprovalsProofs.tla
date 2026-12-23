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
    /\ Genuine \in Texts /\ Shows(GenuineServed, GenuineInner)
BY Domain DEF GenuineServed, GenuineInner, Genuine, ServedSpace, Served, StatementSpace,
              Statements, Texts, RunKeys, Makers, Shows, Decrypts, Trusted, RunKeyOK, Proves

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

LEMMA AddedLemma ==
    \A c \in Checks, v \in Values : Runs_(c) = Runs_([c EXCEPT !.added = v])
BY DEF Checks, Runs_

LEMMA FilingLemma ==
    \A f \in FilingSpace : Confirms(f) => f.given = f.at /\ f.approved = f.held
BY DEF FilingSpace, Ties, Confirms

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
    /\ GenuineShown /\ OnlyListedGiven /\ OnlyApprovedRuns /\ AddedDecidesNothing
    /\ ConfirmedAsApproved

LEMMA TypeGives == TypeOK => Inv
BY DecryptsLemma, PassesOnLemma, ProvesLemma, GenuineLemma, GivesLemma, AdmitLemma, AddedLemma,
   FilingLemma
   DEF Inv, TypeOK, OnlyAskedDecrypted, OnlyRunKeyPassedOn, ProvenAlone, ShownIsSigned,
       Shows, GenuineShown, OnlyListedGiven, OnlyApprovedRuns, AddedDecidesNothing,
       ConfirmedAsApproved

LEMMA StepLemma == TypeOK /\ [Next]_vars => TypeOK'
BY DEF TypeOK, Next, vars

LEMMA ReadInit == Init_read => TypeOK
BY DefaultLemma DEF Init_read, TypeOK, ServedSpace, Served
LEMMA ProveInit == Init_prove => TypeOK
BY DefaultLemma, GenuineLemma DEF Init_prove, TypeOK
LEMMA GiveInit == Init_give => TypeOK
BY DefaultLemma, GenuineLemma DEF Init_give, TypeOK
LEMMA AdmitInit == Init_admit => TypeOK
BY DefaultLemma, GenuineLemma DEF Init_admit, TypeOK
LEMMA FileInit == Init_file => TypeOK
BY DefaultLemma, GenuineLemma DEF Init_file, TypeOK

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
=============================================================================
