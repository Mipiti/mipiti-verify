-------------------------- MODULE AuditPostQuantum --------------------------
(***************************************************************************)
(* The post-quantum half of what `mipiti-verify audit` accepts.            *)
(*                                                                         *)
(* An artifact the platform or a workspace signs carries an ECDSA          *)
(* signature and, where its signer has one, a second signature by an       *)
(* ML-DSA-87 key, its companion. This module states what the auditor's     *)
(* acceptance of that second signature guarantees, apart from ECDSA: the   *)
(* threat is an attacker who can forge any ECDSA signature (a quantum      *)
(* computer) and controls every byte of the package, but holds no ML-DSA   *)
(* private key but their own.                                              *)
(*                                                                         *)
(* Two views, each its own specification:                                  *)
(*                                                                         *)
(*  - one artifact checked by `post_quantum.check` (a report, a manifest,  *)
(*    a run's results hash, a customer DSSE bundle): what the trusted key  *)
(*    set pairs with its ECDSA key, the key content the ECDSA signature    *)
(*    covers names, the signature it carries and the key it carries, and   *)
(*    the auditor's setting --require-post-quantum (on by default) or      *)
(*    --allow-classical;                                                   *)
(*                                                                         *)
(*  - an audit package under the auditor's pin of a workspace's companion  *)
(*    (--expected-workspace-pq-key): every run row of the package, the     *)
(*    latest and each contributing one, keyless, workspace-signed or a     *)
(*    customer DSSE bundle, against the pin.                               *)
(*                                                                         *)
(* Who made a signature is the ground truth (`sigBy`, `sigOver`); what     *)
(* the verifier reads are the claims (`kid`, `embedded`, `named`, the      *)
(* package's workspace field), which the attacker writes. The properties   *)
(* speak of the ground truth, the verifier of the claims. The signature    *)
(* oracle is: a signature verifies under key k over message m iff k made   *)
(* it over m.                                                              *)
(*                                                                         *)
(* `Mutant` names a guard a regression drops ("none" for the shipped       *)
(* verifier); each mutant must break the property it guards, which CI      *)
(* checks. `tests/test_spec_invariants.py` and                             *)
(* `formal/check_post_quantum.py` drive the shipped code through every     *)
(* state below and require its verdict to equal `Accept` / `PinAccept`.    *)
(* `AuditPostQuantumProofs.tla` proves the properties for the shipped      *)
(* verifier.                                                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Mutant

\* The genuine companion, and any other key (the attacker's).
KP == "kp"
KA == "ka"
NOKEY == "nokey"
BAD == "bad"
Keys == {KP, KA}
OptKey == Keys \cup {NOKEY}

M(name) == Mutant = name

(***************************************************************************)
(* One artifact.                                                           *)
(***************************************************************************)
Artifacts == [
    require   : BOOLEAN,           \* --require-post-quantum in force
    trusted   : BOOLEAN,           \* a key set was consulted (JWKS, anchors, a pin)
    companion : {KP, NOKEY},       \* the companion it publishes for the ECDSA key
    holds     : BOOLEAN,           \* it carries the companion's public key
    named     : OptKey \cup {BAD}, \* the key ECDSA-signed content names (BAD: a form not known)
    sigBy     : OptKey,            \* who made the ML-DSA signature (NOKEY: none carried)
    sigOver   : {"msg", "other"},  \* over this artifact's message, or another's
    kid       : OptKey,            \* the key the artifact says signed it
    embedded  : OptKey,            \* the public key the artifact carries
    algOk     : BOOLEAN            \* the algorithm it names is ML-DSA-87
]

\* A key set not consulted pairs nothing and holds nothing.
ArtifactSpace == {a \in Artifacts : ~a.trusted => (a.companion = NOKEY /\ ~a.holds)}

Companion(a) == IF a.trusted /\ ~M("pairing_ignored") THEN a.companion ELSE NOKEY
Required(a)  == IF a.named \in Keys THEN a.named ELSE Companion(a)
Kid(a)       == IF a.kid # NOKEY THEN a.kid ELSE Required(a)
FromSet(a)   == a.trusted /\ a.holds /\ Kid(a) = KP
KeyUsed(a)   == IF FromSet(a) THEN KP ELSE a.embedded

\* `post_quantum._check`, in its order.
Status(a) ==
    IF a.named = BAD THEN "failed"
    ELSE IF a.named \in Keys /\ Companion(a) # NOKEY /\ a.named # Companion(a) THEN "failed"
    ELSE IF a.sigBy = NOKEY THEN (IF Required(a) # NOKEY THEN "failed" ELSE "classical")
    ELSE IF ~a.algOk THEN "failed"
    ELSE IF a.kid # NOKEY /\ Required(a) # NOKEY /\ a.kid # Required(a) THEN "failed"
    ELSE IF ~FromSet(a) /\ a.embedded # NOKEY /\ Kid(a) # NOKEY /\ a.embedded # Kid(a)
         THEN "failed"
    ELSE IF KeyUsed(a) = NOKEY THEN (IF Required(a) = NOKEY THEN "unchecked" ELSE "failed")
    ELSE IF a.sigBy = KeyUsed(a) /\ a.sigOver = "msg" THEN "dual"
    ELSE "failed"

\* The key that verified is anchored where something an ECDSA forger cannot
\* write named it: the trusted key set holds it, or pairs it with the ECDSA
\* key. A key the artifact names or carries itself is not.
Anchored(a) == FromSet(a) \/ (Companion(a) # NOKEY /\ Kid(a) = Companion(a))

\* `post_quantum.check`: with the requirement on, only a dual signature by an
\* anchored key; otherwise anything but a failure.
Accept(a) ==
    IF a.require /\ ~M("require_ignored")
    THEN Status(a) = "dual" /\ (Anchored(a) \/ M("require_unanchored"))
    ELSE Status(a) # "failed"

(***************************************************************************)
(* An audit package under the workspace companion pin.                     *)
(***************************************************************************)
RowIds == {"latest", "contributing"}
Kinds  == {"keyless", "workspace", "cdsse"}

Rows == [
    kind  : Kinds,
    sigBy : OptKey,               \* who made the row's ML-DSA signature
    over  : {"own", "other"},     \* over its own results hash (PAE), or another's
    claim : OptKey,               \* the key the row says signed it, and carries
    ws    : {"pinned", "other"}   \* the workspace the package's unsigned fields name
]

Packages == [pin : BOOLEAN, rows : [RowIds -> Rows]]

\* `cli._workspace_pq_pin_failure` on one row: the pinned key's signature
\* over the row's own message, the row's copy of the key hashing to the pin.
PinOK(r) == r.sigBy = KP /\ r.over = "own" /\ r.claim = KP

Checked(p) ==
    {x \in RowIds :
        /\ (x = "latest" \/ ~M("pin_latest_only"))
        /\ (p.rows[x].ws = "pinned" \/ ~M("pin_reads_metadata"))
        /\ (x = "latest" \/ p.rows[x].kind # "cdsse" \/ ~M("pin_skips_contributing_dsse"))}

PinAccept(p) == ~p.pin \/ \A x \in Checked(p) : PinOK(p.rows[x])

(***************************************************************************)
(* The two specifications: no step changes what was received.             *)
(***************************************************************************)
VARIABLES art, pkg
vars == <<art, pkg>>

DefaultArt == [require |-> FALSE, trusted |-> FALSE, companion |-> NOKEY, holds |-> FALSE,
               named |-> NOKEY, sigBy |-> NOKEY, sigOver |-> "msg", kid |-> NOKEY,
               embedded |-> NOKEY, algOk |-> TRUE]
DefaultRow == [kind |-> "keyless", sigBy |-> KP, over |-> "own", claim |-> KP, ws |-> "pinned"]
DefaultPkg == [pin |-> FALSE, rows |-> [x \in RowIds |-> DefaultRow]]

Init_artifact == art \in ArtifactSpace /\ pkg = DefaultPkg
Init_pin      == art = DefaultArt /\ pkg \in Packages
Next          == UNCHANGED vars

Spec_artifact == Init_artifact /\ [][Next]_vars
Spec_pin      == Init_pin /\ [][Next]_vars

TypeOK == art \in ArtifactSpace /\ pkg \in Packages

(***************************************************************************)
(* Properties of the artifact.                                             *)
(***************************************************************************)
\* With the requirement on, an accepted artifact carries the genuine
\* companion's signature over its own message: an ECDSA forger, who can
\* write every claim and sign with a key of their own, is refused.
RequireMeansCompanion ==
    Accept(art) /\ art.require => art.sigBy = KP /\ art.sigOver = "msg"

\* Where the trusted key set pairs the ECDSA key with its companion, a
\* stripped, swapped or invalid companion signature is refused whatever the
\* requirement says.
PairingRefusesStrip ==
    Accept(art) /\ art.trusted /\ art.companion = KP => art.sigBy = KP /\ art.sigOver = "msg"

\* Where ECDSA-signed content names the key, an accepted artifact carries
\* that key's signature over its own message.
NamedKeyHolds ==
    Accept(art) /\ art.named \in Keys => art.sigBy = art.named /\ art.sigOver = "msg"

\* A classically signed artifact is accepted only where the auditor allowed
\* it and nothing pairs or names a companion.
ClassicalOnlyWhenAllowed ==
    Accept(art) /\ art.sigBy = NOKEY =>
        ~art.require /\ ~(art.trusted /\ art.companion = KP) /\ art.named = NOKEY

(***************************************************************************)
(* Properties of the package under the pin.                                *)
(***************************************************************************)
\* Every run row of an accepted package, latest and contributing, of every
\* kind, carries the pinned companion's signature over its own message.
PinEveryRow ==
    pkg.pin /\ PinAccept(pkg) =>
        \A x \in RowIds : pkg.rows[x].sigBy = KP /\ pkg.rows[x].over = "own"

\* The pin's verdict reads nothing the package says of its workspace.
PinReadsNoMetadata ==
    \A x \in RowIds, w \in {"pinned", "other"} :
        PinAccept(pkg) = PinAccept([pkg EXCEPT !.rows[x].ws = w])

(***************************************************************************)
(* Witnesses: each must be reachable (TLC finds it violated).              *)
(***************************************************************************)
\* A genuine dual-signed artifact is accepted with the requirement on.
WitDual == ~(Accept(art) /\ art.require)
\* A classically signed artifact is accepted where the auditor allowed it.
WitClassical == ~(Accept(art) /\ art.sigBy = NOKEY)
\* A package passes the pin.
WitPinPass == ~(pkg.pin /\ PinAccept(pkg))
=============================================================================
