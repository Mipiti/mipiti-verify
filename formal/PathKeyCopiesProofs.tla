------------------------ MODULE PathKeyCopiesProofs ------------------------
\* Proof of PathKeyCopies.tla's properties for the shipped code
\* (Mutant = "none"), checked by TLAPS (tlapm), for any machines, any number
\* of keys and any sequence of commands, hand edits and merges. The mutants
\* are the model checker's.

EXTENDS PathKeyCopies, TLAPS

ASSUME Shipped == Mutant = "none"

USE Shipped, Domain DEF M

\* A file a command wrote: everyone listed has the same keys, the one in use
\* among them, none that was not made, and copies that open.
Sound(f, m) ==
    /\ f \in Files
    /\ \A h \in Holders : f[h].ok
    /\ \A h \in Holders : f[h].keys # {} => f[h].use \in f[h].keys
    /\ \A h \in Holders : f[h].keys \subseteq 1..m
    /\ \A g, h \in Holders : f[g].keys # {} /\ f[h].keys # {} => f[g] = f[h]

\* Only a key that was made was kept from anyone.
BarredMade == barred \subseteq (1..made) \X Holders

Inv ==
    /\ BarredMade
    /\ TypeOK /\ NothingInClear /\ RemovedStayOut /\ NoneShed /\ OnlyMachinesApprove
    /\ \A f \in written : Sound(f, made) /\ Copies(f) \subseteq ever
    /\ \A h \in Holders : lines[h].keys \subseteq 1..made
    /\ Copies(lines) \subseteq ever
    /\ ever \subseteq (1..made) \X Holders

LEMMA InitInv == Init => Inv
<1> SUFFICES ASSUME Init PROVE Inv OBVIOUS
<1>1. PICK m \in Machines : lines = First(m) BY DEF Init
<1>2. Sound(lines, 1) BY <1>1 DEF First, Sound, Files, Line, NoLine, Keys, Holders
<1> QED BY <1>1, <1>2 DEF Init, Inv, TypeOK, NothingInClear, RemovedStayOut, NoneShed,
        OnlyMachinesApprove, Copies, First, NoLine, Keys, Holders, Files, Line, BarredMade

\* What a holder that opens the file sees.
LEMMA OpenedLines ==
    ASSUME Inv, NEW a \in Holders, Opens(a)
    PROVE  /\ lines \in written /\ Sound(lines, made)
           /\ \A h \in Holders : lines[h].keys # {} => lines[h] = lines[a]
BY DEF Inv, TypeOK, Opens, SealFits, Sound

\* Writing a sound file of copies nobody is barred from keeps the invariant.
LEMMA WriteKeeps ==
    ASSUME Inv, NEW f, Write(f), made' \in Keys, made <= made', Sound(f, made'),
           clear' = clear, signed' = signed, shed' = FALSE,
           barred' \in SUBSET (Keys \X Holders), BarredMade',
           Copies(f) \cap barred' = {}, ever \cap barred' = {}
    PROVE  Inv'
<1>1. \A g \in written : Sound(g, made') BY DEF Inv, Sound, TypeOK, Keys
<1>2. Copies(f) \subseteq (1..made') \X Holders BY DEF Copies, Sound
<1>3. (1..made) \X Holders \subseteq (1..made') \X Holders BY DEF Inv, TypeOK, Keys
<1>4. ever' \subseteq (1..made') \X Holders BY <1>2, <1>3 DEF Inv, Write
<1>5. ever' \in SUBSET (Keys \X Holders) BY DEF Inv, TypeOK, Write, Copies
<1>6. f \in Files BY DEF Sound
<1>7. TypeOK' BY <1>5, <1>6 DEF Inv, TypeOK, Write
<1>8. \A g \in written' : Sound(g, made') /\ Copies(g) \subseteq ever'
  BY <1>1 DEF Inv, Write
<1>9. \A h \in Holders : lines'[h].keys \subseteq 1..made' BY DEF Write, Sound
<1> QED BY <1>4, <1>7, <1>8, <1>9 DEF Inv, Write, NothingInClear, RemovedStayOut, NoneShed,
        OnlyMachinesApprove

LEMMA GiveKeeps ==
    ASSUME Inv, NEW a \in Holders, NEW to \in SUBSET Holders, Give(a, to) PROVE Inv'
<1> DEFINE f == [h \in Holders |-> IF h \in to THEN lines[a] ELSE lines[h]]
<1>1. /\ lines \in written /\ Sound(lines, made)
      /\ \A h \in Holders : lines[h].keys # {} => lines[h] = lines[a]
  BY OpenedLines DEF Give
<1>2. Write(f) /\ Kept(a, f) BY DEF Give
<1>3. Sound(f, made) BY <1>1 DEF Sound, Files
<1>4. shed' = FALSE
  <2>1. f[a].use = lines[a].use OBVIOUS
  <2>2. lines[a].keys # {} BY DEF Give, Opens
  <2>3. Listed(lines) \subseteq Listed(f) BY <2>2 DEF Listed
  <2> QED BY <1>2, <2>3 DEF Kept, Inv, NoneShed, TypeOK
<1>5. barred' = barred \ (lines[a].keys \X to) BY DEF Give
<1>6. Copies(f) \cap barred' = {}
  <2> SUFFICES ASSUME NEW c \in Copies(f), c \in barred' PROVE FALSE OBVIOUS
  <2>1. CASE c[2] \in to BY <2>1, <1>5 DEF Copies
  <2>2. CASE c[2] \notin to
    <3>1. c \in Copies(lines) BY <2>2 DEF Copies
    <3> QED BY <3>1, <1>5 DEF Inv, RemovedStayOut
  <2> QED BY <2>1, <2>2
<1>7. made' = made /\ clear' = clear /\ signed' = signed BY DEF Give
<1>8. BarredMade' BY <1>5, <1>7 DEF Inv, BarredMade
<1> QED BY <1>2, <1>3, <1>4, <1>5, <1>6, <1>7, <1>8, WriteKeeps
        DEF Inv, TypeOK, RemovedStayOut, Keys

LEMMA AnewSound ==
    ASSUME Inv, NEW a \in Holders, lines[a].keys # {}, NEW out \in SUBSET Holders,
           made < MaxKey
    PROVE  /\ Sound(Anew(a, made + 1, out), made + 1)
           /\ made + 1 \in Keys
           /\ \A h \in Holders : h \in out => Anew(a, made + 1, out)[h].keys = {}
<1>1. made \in Nat /\ made + 1 \in Keys /\ 1..made \subseteq 1..(made + 1)
  BY DEF Inv, TypeOK, Keys
<1>2. lines[a].keys \subseteq 1..made BY DEF Inv
<1>3. lines[a].keys \in SUBSET Keys BY DEF Inv, TypeOK, Files, Line
<1> QED BY <1>1, <1>2, <1>3 DEF Anew, Sound, Files, Line, NoLine

LEMMA RotateKeeps ==
    ASSUME Inv, NEW a \in Holders, NEW out \in SUBSET Holders, Rotate(a, out) PROVE Inv'
<1> DEFINE k == made + 1
           f == Anew(a, k, out)
<1>1. /\ lines \in written /\ Sound(lines, made)
      /\ \A h \in Holders : lines[h].keys # {} => lines[h] = lines[a]
  BY OpenedLines DEF Rotate
<1>2. /\ Write(f) /\ Kept(a, f) /\ barred' = barred \cup ({k} \X out) /\ made' = k
      /\ clear' = clear /\ signed' = signed /\ made < MaxKey /\ a \notin out
      /\ lines[a].keys # {}
  BY DEF Rotate, Opens
<1>3. /\ Sound(f, k) /\ k \in Keys /\ \A h \in Holders : h \in out => f[h].keys = {}
  BY <1>2, AnewSound
<1>4. made \in Nat /\ k \notin 1..made /\ made <= k BY DEF Inv, TypeOK, Keys
<1>5. shed' = FALSE
  <2>1. lines[a].use \in 1..made BY <1>1, <1>2 DEF Sound
  <2>2. f[a].use = k BY <1>2 DEF Anew
  <2> QED BY <1>2, <1>4, <2>1, <2>2 DEF Kept, Inv, NoneShed, TypeOK
<1>6. ever \cap barred' = {} BY <1>2, <1>4 DEF Inv, RemovedStayOut
<1>7. Copies(f) \cap barred' = {}
  <2> SUFFICES ASSUME NEW c \in Copies(f), c \in barred' PROVE FALSE OBVIOUS
  <2>1. c \in Keys \X Holders /\ c[1] \in f[c[2]].keys BY DEF Copies
  <2>2. c[2] \notin out BY <1>3, <2>1
  <2>3. c \in barred BY <1>2, <2>2
  <2>4. c[1] # k BY <2>3, <1>4 DEF Inv, BarredMade
  <2>5. lines[c[2]].keys # {} /\ c[1] \in lines[a].keys BY <2>1, <2>2, <2>4 DEF Anew, NoLine
  <2>6. c \in Copies(lines) BY <1>1, <2>1, <2>5 DEF Copies
  <2> QED BY <2>3, <2>6 DEF Inv, RemovedStayOut
<1>8. barred' \in SUBSET (Keys \X Holders) BY <1>2, <1>3 DEF Inv, TypeOK
<1>9. BarredMade' BY <1>2, <1>4 DEF Inv, BarredMade, TypeOK, Keys
<1> QED BY <1>2, <1>3, <1>4, <1>5, <1>6, <1>7, <1>8, <1>9, WriteKeeps

LEMMA SettleKeeps ==
    ASSUME Inv, NEW a \in Holders, Settle(a) PROVE Inv'
<1> DEFINE k == made + 1
           f == Anew(a, k, {})
<1>1. /\ Write(f) /\ barred' = barred \ (Keys \X Listed(lines)) /\ made' = k
      /\ clear' = clear /\ signed' = signed /\ shed' = shed /\ made < MaxKey
      /\ lines[a].keys # {}
  BY DEF Settle
<1>2. Sound(f, k) /\ k \in Keys BY <1>1, AnewSound
<1>3. made \in Nat /\ made <= k BY DEF Inv, TypeOK, Keys
<1>4. Copies(f) \cap barred' = {}
  <2> SUFFICES ASSUME NEW c \in Copies(f), c \in barred' PROVE FALSE OBVIOUS
  <2>1. c \in Keys \X Holders /\ c[1] \in f[c[2]].keys BY DEF Copies
  <2>2. lines[c[2]].keys # {} BY <2>1 DEF Anew, NoLine
  <2> QED BY <1>1, <2>1, <2>2 DEF Listed
<1>5. ever \cap barred' = {} /\ barred' \in SUBSET (Keys \X Holders)
  BY <1>1 DEF Inv, RemovedStayOut, TypeOK
<1>6. BarredMade' BY <1>1, <1>3 DEF Inv, BarredMade, TypeOK, Keys
<1>7. shed' = FALSE BY <1>1 DEF Inv, NoneShed, TypeOK
<1> QED BY <1>1, <1>2, <1>3, <1>4, <1>5, <1>6, <1>7, WriteKeeps

LEMMA RetireKeeps ==
    ASSUME Inv, NEW a \in Holders, NEW k \in Keys, Retire(a, k) PROVE Inv'
<1> DEFINE f == [h \in Holders |-> [lines[h] EXCEPT !.keys = @ \ {k}]]
<1>1. /\ lines \in written /\ Sound(lines, made)
      /\ \A h \in Holders : lines[h].keys # {} => lines[h] = lines[a]
  BY OpenedLines DEF Retire
<1>2. /\ Write(f) /\ Kept(a, f) /\ made' = made /\ clear' = clear /\ barred' = barred
      /\ signed' = signed /\ k # lines[a].use /\ lines[a].keys # {}
  BY DEF Retire, Opens
<1>3. lines \in Files BY DEF Inv, TypeOK
<1>4. \A h \in Holders : f[h] = [keys |-> lines[h].keys \ {k}, use |-> lines[h].use,
                                    ok |-> lines[h].ok]
  BY <1>3 DEF Files, Line
<1>5. Sound(f, made) BY <1>1, <1>2, <1>3, <1>4 DEF Sound, Files, Line
<1>6. shed' = FALSE
  <2>1. \A h \in Holders : lines[h].keys # {} => lines[h].use \in f[h].keys
    BY <1>1, <1>2, <1>4 DEF Sound
  <2>2. Listed(lines) \subseteq Listed(f) BY <2>1 DEF Listed
  <2> QED BY <1>2, <2>2 DEF Kept, Inv, NoneShed, TypeOK
<1>7. Copies(f) \subseteq Copies(lines) BY <1>4 DEF Copies
<1>8. Copies(f) \cap barred' = {} BY <1>2, <1>7 DEF Inv, RemovedStayOut
<1>9. BarredMade' BY <1>2 DEF Inv, BarredMade
<1> QED BY <1>2, <1>5, <1>6, <1>8, <1>9, WriteKeeps DEF Inv, TypeOK, RemovedStayOut, Keys

LEMMA EditKeeps ==
    ASSUME Inv, NEW from \in [Holders -> written \cup {Blank}], NEW hurt \in SUBSET Holders,
           NEW s \in written, Edit(from, hurt, s)
    PROVE  Inv'
<1>0. \A h \in Holders : from[h][h] \in Line
                         /\ (from[h][h] = NoLine \/ \E w \in written : from[h][h] = w[h])
  BY DEF Blank, Inv, TypeOK, Files, NoLine, Line
<1>1. \A h \in Holders : lines'[h] \in Line
                         /\ (lines'[h].keys = {} \/ \E w \in written : lines'[h].keys = w[h].keys)
  BY <1>0 DEF Edit, Line, NoLine
<1>2. lines' \in Files BY <1>1 DEF Edit, Files
<1>3. \A h \in Holders : lines'[h].keys \subseteq 1..made
  BY <1>1 DEF Inv, Sound
<1>4. Copies(lines') \subseteq ever
  <2> SUFFICES ASSUME NEW c \in Copies(lines') PROVE c \in ever OBVIOUS
  <2>1. c \in Keys \X Holders /\ c[1] \in lines'[c[2]].keys BY DEF Copies
  <2>2. PICK w \in written : lines'[c[2]].keys = w[c[2]].keys BY <1>1, <2>1
  <2>3. c \in Copies(w) BY <2>1, <2>2 DEF Copies
  <2> QED BY <2>3 DEF Inv
<1>5. UNCHANGED <<made, written, ever, clear, barred, signed, shed>> /\ seal' = s BY DEF Edit
<1> QED BY <1>2, <1>3, <1>4, <1>5 DEF Inv, TypeOK, NothingInClear, RemovedStayOut, NoneShed,
        OnlyMachinesApprove, BarredMade, Copies

LEMMA NextInv == Inv /\ [Next]_vars => Inv'
<1> SUFFICES ASSUME Inv, [Next]_vars PROVE Inv' OBVIOUS
<1>1. ASSUME NEW h \in Holders, Approve(h) PROVE Inv'
  BY <1>1 DEF Approve, Inv, TypeOK, NothingInClear, RemovedStayOut, NoneShed,
     OnlyMachinesApprove, BarredMade, Copies
<1>2. CASE UNCHANGED vars
  BY <1>2 DEF vars, Inv, TypeOK, NothingInClear, RemovedStayOut, NoneShed,
     OnlyMachinesApprove, BarredMade, Copies
<1> QED BY <1>1, <1>2, GiveKeeps, RotateKeeps, SettleKeeps, RetireKeeps, EditKeeps DEF Next

LEMMA InvGives == Inv => OneKeyInUse /\ OpenedAsWritten /\ OpensForAll
BY OpenedLines DEF OneKeyInUse, OpenedAsWritten, OpensForAll, Inv, TypeOK, Opens, SealFits, Sound

THEOREM Safety ==
    Spec => [](TypeOK /\ NothingInClear /\ RemovedStayOut /\ OneKeyInUse /\ OpenedAsWritten
               /\ OpensForAll /\ NoneShed /\ OnlyMachinesApprove)
<1>1. Inv => TypeOK /\ NothingInClear /\ RemovedStayOut /\ OneKeyInUse /\ OpenedAsWritten
             /\ OpensForAll /\ NoneShed /\ OnlyMachinesApprove
  BY InvGives DEF Inv
<1> QED BY <1>1, InitInv, NextInv, PTL DEF Spec
=============================================================================
