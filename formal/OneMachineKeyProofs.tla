----------------------- MODULE OneMachineKeyProofs -----------------------
\* Proof of OneMachineKey.tla's OneForEver and OneHeld for any set of keys
\* and commands of any number, checked by TLAPS (tlapm). TLC checks them at
\* two keys.
\*
\* While the keychain was never absent a machine holds at most one key, and
\* every key a command worked with is that one: a key is made only where the
\* keychain answers that it holds none and there is no file. Only the shipped
\* guards are proved (Mutant = "none"); the mutants are the model checker's.

EXTENDS OneMachineKey, TLAPS

ASSUME Shipped == Mutant = "none"

One ==
    ~gone => /\ chain = None \/ file = None
             /\ used \subseteq Held(chain, file)

Inv == TypeOK /\ One /\ OneHeld

USE Shipped, NoneIsNoKey DEF M

LEMMA InitInv == Init => Inv
BY DEF Init, Inv, TypeOK, One, OneHeld, Held, Says

LEMMA ChangeStep == Inv /\ Change => Inv'
BY DEF Inv, Change, TypeOK, One, OneHeld, Held

LEMMA UseStep == Inv /\ Use => Inv'
<1> SUFFICES ASSUME Inv, Use PROVE Inv' OBVIOUS
<1> DEFINE k == Found[2]
<1>1. k \in Keys /\ k \in {chain, file}
    BY DEF Inv, Use, Found, TypeOK, Says
<1>2. says = "answers" => Held(chain, file) = {k}
    BY <1>1 DEF Inv, Use, Found, TypeOK, Held
<1>3. UNCHANGED <<chain, file, says, made>> /\ used' = used \cup {k}
      /\ worked' = (IF says = "answers" THEN worked \cup {<<k, Held(chain, file)>>} ELSE worked)
      /\ gone' = (gone \/ says = "absent")
    BY DEF Use, Work
<1>4. TypeOK' BY <1>1, <1>3 DEF Inv, TypeOK, Held
<1>5. One' BY <1>1, <1>3 DEF Inv, One, Held, TypeOK
<1>6. OneHeld' BY <1>2, <1>3 DEF Inv, OneHeld
<1> QED BY <1>4, <1>5, <1>6 DEF Inv

LEMMA MakeStep ==
    ASSUME Inv, NEW k \in Keys, NEW written \in BOOLEAN, Make(k, written)
    PROVE  Inv'
<1>1. file = None /\ says \in {"answers", "absent"} /\ (says = "answers" => chain = None)
    BY DEF Inv, Make, Found, TypeOK, Says
<1>2. UNCHANGED says /\ made' = made \cup {k} /\ used' = used \cup {k}
      /\ worked' = (IF says = "answers" THEN worked \cup {<<k, Held(chain', file')>>} ELSE worked)
      /\ gone' = (gone \/ says = "absent")
    BY DEF Make, Work
<1>3. \/ chain' = k /\ file' = file /\ says = "answers"
      \/ file' = k /\ chain' = chain
    BY DEF Make
<1>4. says = "answers" => Held(chain', file') = {k} BY <1>1, <1>3 DEF Held
<1>5. TypeOK' BY <1>2, <1>3 DEF Inv, TypeOK, Held
<1>6. One'
    <2> SUFFICES ASSUME ~gone' PROVE (chain' = None \/ file' = None)
                                     /\ used' \subseteq Held(chain', file')
        BY DEF One
    <2>1. says = "answers" /\ ~gone BY <1>1, <1>2 DEF Inv, TypeOK
    <2>2. used = {} BY <2>1, <1>1 DEF Inv, One, Held
    <2> QED BY <2>1, <2>2, <1>1, <1>2, <1>3, <1>4
<1>7. OneHeld' BY <1>2, <1>4 DEF Inv, OneHeld
<1> QED BY <1>5, <1>6, <1>7 DEF Inv

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. CASE Change BY <1>1, ChangeStep
<1>2. CASE Use BY <1>2, UseStep
<1>3. CASE \E k \in Keys, written \in BOOLEAN: Make(k, written) BY <1>3, MakeStep
<1>4. CASE UNCHANGED vars BY <1>4 DEF vars, Inv, TypeOK, One, OneHeld, Held
<1> QED BY <1>1, <1>2, <1>3, <1>4 DEF Next

LEMMA Enough == Inv => OneForEver
BY DEF Inv, One, OneForEver, Held

THEOREM Safety == Spec => [](OneForEver /\ OneHeld)
<1>1. Spec => []Inv BY InitInv, NextInv, PTL DEF Spec
<1>2. Inv => OneForEver /\ OneHeld BY Enough DEF Inv
<1> QED BY <1>1, <1>2, PTL
=============================================================================
