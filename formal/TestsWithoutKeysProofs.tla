----------------------- MODULE TestsWithoutKeysProofs -----------------------
\* Proof of TestsWithoutKeys.tla's properties for the shipped code
\* (Mutant = "none"), checked by TLAPS (tlapm), for any keys, any tests and
\* runs of any length. The mutants are the model checker's.

EXTENDS TestsWithoutKeys, TLAPS

ASSUME Shipped == Mutant = "none"

USE Shipped, Domain DEF M, Held

Inv == TypeOK /\ NoKeyRead /\ NoKeyHanded /\ OnlyApprovedRan

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, NoKeyRead, NoKeyHanded, OnlyApprovedRan

LEMMA StartsKeeps ==
    ASSUME Inv, NEW env \in Held, env \cap Keys = {}, Starts(env)
    PROVE  read' \in Held /\ handed' \in Held /\ NoKeyRead' /\ NoKeyHanded'
BY DEF Inv, TypeOK, Starts, Given, NoKeyRead, NoKeyHanded

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. ASSUME NEW env \in Held, RunTests(env) PROVE Inv'
  BY <1>1, StartsKeeps DEF RunTests, Inv, TypeOK, OnlyApprovedRan
<1>2. ASSUME NEW env \in Held, Compile(env) PROVE Inv'
  BY <1>2, StartsKeeps DEF Compile, Inv, TypeOK, OnlyApprovedRan
<1>3. ASSUME NEW named \in SUBSET Tests, Exchange(named) PROVE Inv'
  BY <1>3 DEF Exchange, Inv, TypeOK, NoKeyRead, NoKeyHanded, OnlyApprovedRan
<1>4. ASSUME NEW named \in SUBSET Tests, NEW env \in Held, Fetch(env, named) PROVE Inv'
  BY <1>4 DEF Fetch, Inv, TypeOK, NoKeyRead, NoKeyHanded, OnlyApprovedRan
<1>5. CASE UNCHANGED vars
  BY <1>5 DEF vars, Inv, TypeOK, NoKeyRead, NoKeyHanded, OnlyApprovedRan
<1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5 DEF Next

THEOREM Safety == Spec => []Inv
BY InitInv, NextInv, PTL DEF Spec
=============================================================================
