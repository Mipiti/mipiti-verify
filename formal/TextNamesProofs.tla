-------------------------- MODULE TextNamesProofs --------------------------
\* Proof of TextNames.tla's NothingLeaves for any characters, any path and
\* texts and encodings of any length, checked by TLAPS (tlapm). TLC checks it
\* at one path and texts of seven characters.
\*
\* What the reader looks for is where the writer has the path: every step
\* leaves the path's characters in order, with nothing between them the reader
\* does not skip and nothing joined to them. Only the shipped guards are proved
\* (Mutant = "none"); the mutants are the model checker's.

EXTENDS TextNames, TLAPS

ASSUME Shipped == Mutant = "none"

Placed ==
    /\ text \in Seq(Chars) /\ wraps \in Nat
    /\ at \in [1..N -> 1..Len(text)]
    /\ \A i, j \in 1..N: i < j => at[i] < at[j]
    /\ ReadAt(text, at)

USE Shipped, Constants DEF M

LEMMA Lengths == N \in Nat /\ N >= 1 /\ (\A i \in 1..N: Path[i] \in Chars)
BY DEF N

LEMMA InitPlaced == Init => Placed
BY Lengths DEF Init, Placed, ReadAt, N

LEMMA Inserted ==
    ASSUME NEW t \in Seq(Chars), NEW k \in 1..(Len(t) + 1), NEW c \in Chars
    PROVE  /\ InsertAt(t, k, c) \in Seq(Chars)
           /\ Len(InsertAt(t, k, c)) = Len(t) + 1
           /\ \A i \in 1..(Len(t) + 1): InsertAt(t, k, c)[i] =
                 IF i < k THEN t[i] ELSE IF i = k THEN c ELSE t[i - 1]
<1> DEFINE u == InsertAt(t, k, c)
<1>1. \A i \in 1..(Len(t) + 1):
         (IF i < k THEN t[i] ELSE IF i = k THEN c ELSE t[i - 1]) \in Chars
    OBVIOUS
<1>2. u \in [1..(Len(t) + 1) -> Chars] BY <1>1 DEF InsertAt
<1>3. u \in Seq(Chars) /\ Len(u) = Len(t) + 1 BY <1>2
<1> QED BY <1>3 DEF InsertAt

LEMMA Ordered == Placed => \A i, j \in 1..N: i < j => at[i] < at[j]
BY DEF Placed

LEMMA PutPlaced ==
    ASSUME Placed, NEW k \in 1..(Len(text) + 1), NEW c \in Chars, Put(k, c),
           \A i \in 1..(N - 1): at[i] < k /\ k <= at[i + 1] => Skipped(c, i),
           k = at[1] => c \notin Joiners,
           k = at[N] + 1 => c \notin Joiners
    PROVE  Placed'
<1> DEFINE u == InsertAt(text, k, c)
           g == Shifted(k)
<1>1. text' = u /\ at' = g /\ wraps' = wraps BY DEF Put
<1>2. /\ u \in Seq(Chars) /\ Len(u) = Len(text) + 1
      /\ \A i \in 1..(Len(text) + 1): u[i] =
            IF i < k THEN text[i] ELSE IF i = k THEN c ELSE text[i - 1]
    BY Inserted DEF Placed
<1>3. text \in Seq(Chars) /\ Len(text) \in Nat /\ at \in [1..N -> 1..Len(text)]
    BY DEF Placed
<1>4. /\ g \in [1..N -> 1..Len(u)]
      /\ \A i \in 1..N: g[i] = IF at[i] >= k THEN at[i] + 1 ELSE at[i]
    BY <1>2, <1>3 DEF Shifted
<1>5. \A i \in 1..N: u[g[i]] = Path[i]
    <2> TAKE i \in 1..N
    <2>1. text[at[i]] = Path[i] /\ at[i] \in 1..Len(text) BY <1>3 DEF Placed, ReadAt
    <2>2. CASE at[i] >= k
        <3>1. g[i] = at[i] + 1 /\ at[i] + 1 \in 1..(Len(text) + 1) BY <1>3, <1>4, <2>1, <2>2
        <3>2. u[at[i] + 1] = text[(at[i] + 1) - 1] BY <1>2, <2>1, <2>2, <3>1
        <3> QED BY <2>1, <3>1, <3>2
    <2>3. CASE at[i] < k
        <3>1. g[i] = at[i] /\ at[i] \in 1..(Len(text) + 1) BY <1>3, <1>4, <2>1, <2>3
        <3> QED BY <1>2, <2>1, <2>3, <3>1
    <2> QED BY <2>1, <2>2, <2>3
<1>6. ASSUME NEW i \in 1..(N - 1) PROVE
         /\ g[i] < g[i + 1]
         /\ \A j \in 1..Len(u): g[i] < j /\ j < g[i + 1] => Skipped(u[j], i)
    <2>1. i \in 1..N /\ i + 1 \in 1..N BY Lengths
    <2>2. at[i] < at[i + 1] BY <1>6 DEF Placed, ReadAt
    <2>3. at[i] \in 1..Len(text) /\ at[i + 1] \in 1..Len(text) BY <1>3, <2>1
    <2>4. g[i] < g[i + 1] BY <1>4, <2>1, <2>2, <2>3
    <2>5. ASSUME NEW j \in 1..Len(u), g[i] < j, j < g[i + 1] PROVE Skipped(u[j], i)
        <3>1. \A l \in 1..Len(text): at[i] < l /\ l < at[i + 1] => Skipped(text[l], i)
            BY <1>6 DEF Placed, ReadAt
        <3>2. CASE j < k
            <4>1. j \in 1..Len(text) /\ at[i] < j /\ j < at[i + 1]
                BY <1>2, <1>3, <1>4, <2>1, <2>3, <2>5, <3>2
            <4> QED BY <1>2, <2>5, <3>1, <3>2, <4>1
        <3>3. CASE j = k
            <4>1. at[i] < k /\ k <= at[i + 1]
                BY <1>2, <1>3, <1>4, <2>1, <2>3, <2>5, <3>3
            <4> QED BY <1>2, <1>6, <2>5, <3>3, <4>1
        <3>4. CASE j > k
            <4>1. j - 1 \in 1..Len(text) /\ at[i] < j - 1 /\ j - 1 < at[i + 1]
                BY <1>2, <1>3, <1>4, <2>1, <2>3, <2>5, <3>4
            <4>2. u[j] = text[j - 1] BY <1>2, <2>5, <3>4
            <4> QED BY <3>1, <4>1, <4>2
        <3> QED BY <1>2, <1>3, <2>5, <3>2, <3>3, <3>4
    <2> QED BY <2>4, <2>5
<1>7. g[1] > 1 => Apart(u[g[1] - 1])
    <2> SUFFICES ASSUME g[1] > 1 PROVE Apart(u[g[1] - 1]) OBVIOUS
    <2>1. 1 \in 1..N /\ at[1] \in 1..Len(text) BY <1>3, Lengths
    <2>2. at[1] > 1 => Apart(text[at[1] - 1]) BY DEF Placed, ReadAt
    <2>3. CASE k = at[1]
        <3>1. g[1] - 1 = k BY <1>4, <2>1, <2>3
        <3> QED BY <1>2, <2>1, <2>3, <3>1 DEF Apart
    <2>4. CASE k < at[1]
        <3>1. g[1] - 1 = at[1] /\ at[1] \in 1..(Len(text) + 1) /\ at[1] > 1
            BY <1>3, <1>4, <2>1, <2>4
        <3>2. u[at[1]] = text[at[1] - 1] BY <1>2, <2>1, <2>4, <3>1
        <3> QED BY <2>2, <3>1, <3>2
    <2>5. CASE k > at[1]
        <3>1. g[1] = at[1] /\ at[1] - 1 \in 1..(Len(text) + 1) /\ at[1] - 1 < k
            BY <1>3, <1>4, <2>1, <2>5
        <3>2. u[at[1] - 1] = text[at[1] - 1] BY <1>2, <3>1
        <3> QED BY <2>2, <2>1, <3>1, <3>2
    <2> QED BY <2>1, <2>3, <2>4, <2>5
<1>8. g[N] < Len(u) => Apart(u[g[N] + 1])
    <2> SUFFICES ASSUME g[N] < Len(u) PROVE Apart(u[g[N] + 1]) OBVIOUS
    <2>1. N \in 1..N /\ at[N] \in 1..Len(text) BY <1>3, Lengths
    <2>2. at[N] < Len(text) => Apart(text[at[N] + 1]) BY DEF Placed, ReadAt
    <2>3. CASE k = at[N] + 1
        <3>1. g[N] + 1 = k BY <1>4, <2>1, <2>3
        <3> QED BY <1>2, <2>1, <2>3, <3>1 DEF Apart
    <2>4. CASE k <= at[N]
        <3>1. /\ g[N] = at[N] + 1 /\ at[N] < Len(text)
              /\ at[N] + 2 \in 1..(Len(text) + 1)
            BY <1>2, <1>3, <1>4, <2>1, <2>4
        <3>2. u[at[N] + 2] = text[(at[N] + 2) - 1] BY <1>2, <2>1, <2>4, <3>1
        <3>3. (at[N] + 2) - 1 = at[N] + 1 /\ g[N] + 1 = at[N] + 2 BY <2>1, <3>1
        <3> QED BY <2>2, <3>1, <3>2, <3>3
    <2>5. CASE k > at[N] + 1
        <3>1. /\ g[N] = at[N] /\ at[N] < Len(text)
              /\ at[N] + 1 \in 1..(Len(text) + 1) /\ at[N] + 1 < k
            BY <1>3, <1>4, <2>1, <2>5
        <3>2. u[at[N] + 1] = text[at[N] + 1] BY <1>2, <3>1
        <3> QED BY <2>2, <3>1, <3>2
    <2> QED BY <1>3, <2>1, <2>3, <2>4, <2>5
<1>9. ReadAt(u, g) BY <1>5, <1>6, <1>7, <1>8 DEF ReadAt
<1>10. \A i, j \in 1..N: i < j => g[i] < g[j] BY <1>3, <1>4, Ordered
<1> QED BY <1>1, <1>2, <1>4, <1>9, <1>10 DEF Placed

LEMMA AroundPlaced ==
    ASSUME Placed, NEW k \in 1..(Len(text) + 1), NEW c \in Chars, Around(k, c)
    PROVE  Placed'
<1>1. at \in [1..N -> 1..Len(text)] /\ 1 \in 1..N /\ N \in 1..N BY Lengths DEF Placed
<1>2. ASSUME NEW i \in 1..(N - 1), at[i] < k, k <= at[i + 1] PROVE FALSE
    <2>1. i \in 1..N /\ i + 1 \in 1..N BY Lengths
    <2>2. at[1] <= at[i] BY <1>1, <2>1, Ordered
    <2>3. at[i + 1] <= at[N] BY <1>1, <2>1, Ordered, Lengths
    <2> QED BY <1>1, <1>2, <2>1, <2>2, <2>3 DEF Around
<1> QED BY <1>2, PutPlaced DEF Around

LEMMA WithinPlaced ==
    ASSUME Placed, NEW k \in 1..(Len(text) + 1), NEW c \in Chars, Within(k, c)
    PROVE  Placed'
<1>1. at \in [1..N -> 1..Len(text)] /\ 1 \in 1..N /\ N \in 1..N BY Lengths DEF Placed
<1>2. PICK i \in 1..(N - 1): /\ at[i] < k /\ k <= at[i + 1]
                             /\ c \in Marks \/ (c = Detour /\ Path[i] = Slash)
    BY DEF Within
<1>3. i \in 1..N /\ i + 1 \in 1..N BY Lengths
<1>4. ASSUME NEW j \in 1..(N - 1), at[j] < k, k <= at[j + 1] PROVE j = i
    <2>1. j \in 1..N /\ j + 1 \in 1..N BY Lengths
    <2>2. ~(j < i)
        <3> SUFFICES ASSUME j < i PROVE FALSE OBVIOUS
        <3>1. at[j + 1] <= at[i] BY <1>1, <1>3, <2>1, Ordered
        <3> QED BY <1>1, <1>2, <1>3, <1>4, <2>1, <3>1
    <2>3. ~(i < j)
        <3> SUFFICES ASSUME i < j PROVE FALSE OBVIOUS
        <3>1. at[i + 1] <= at[j] BY <1>1, <1>3, <2>1, Ordered
        <3> QED BY <1>1, <1>2, <1>3, <1>4, <2>1, <3>1
    <2> QED BY <2>2, <2>3
<1>5. k # at[1]
    <2>1. at[1] <= at[i] BY <1>1, <1>3, Ordered
    <2> QED BY <1>1, <1>2, <1>3, <2>1
<1>6. k # at[N] + 1
    <2>1. at[i + 1] <= at[N] BY <1>1, <1>3, Ordered, Lengths
    <2> QED BY <1>1, <1>2, <1>3, <2>1
<1>7. \A j \in 1..(N - 1): at[j] < k /\ k <= at[j + 1] => Skipped(c, j)
    BY <1>2, <1>4 DEF Skipped
<1>8. Put(k, c) BY DEF Within
<1> QED BY <1>5, <1>6, <1>7, <1>8, PutPlaced

LEMMA NextPlaced == Placed /\ [Next]_vars => Placed'
<1> SUFFICES ASSUME Placed, [Next]_vars PROVE Placed' OBVIOUS
<1>1. CASE \E k \in 1..(Len(text) + 1), c \in Chars: Around(k, c) \/ Within(k, c)
    BY <1>1, AroundPlaced, WithinPlaced
<1>2. CASE Wrap BY <1>2 DEF Wrap, Placed, ReadAt
<1>3. CASE UNCHANGED vars BY <1>3 DEF vars, Placed, ReadAt
<1> QED BY <1>1, <1>2, <1>3 DEF Next

LEMMA Enough == Placed => NothingLeaves
BY DEF Placed, NothingLeaves, Refused, Names

THEOREM Safety == Spec => []NothingLeaves
<1>1. Spec => []Placed BY InitPlaced, NextPlaced, PTL DEF Spec
<1> QED BY <1>1, Enough, PTL
=============================================================================
