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
(*  - an audit package, a latest run and a contributing run, keyless or a  *)
(*    bundle signed with the customer's own key, as the audit command      *)
(*    accepts it: each row's own check (a bundle against the pinned key,   *)
(*    then the row's post-quantum check, paired by the pin of the          *)
(*    companion, or, for a keyless row, by the platform's key set),        *)
(*    composed with the auditor's pin of the workspace's companion         *)
(*    (--expected-workspace-pq-key) and of its key on every row.           *)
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
(* checks. `formal/check_post_quantum.py` drives the shipped functions     *)
(* through every state below and requires their verdict to equal `Accept`  *)
(* and `PinOK`; `tests/test_spec_invariants.py` audits packages through    *)
(* the audit command and requires its verdict to be `PackageAccept`.       *)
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
(* An audit package: a latest run and a contributing run, under the        *)
(* auditor's settings.                                                     *)
(*                                                                         *)
(* A row is a DSSE bundle signed with the customer's own key, or one that  *)
(* key did not sign ("keyless": keyless, or notarized by the platform      *)
(* alone; the post-quantum checks treat them alike). The auditor holds or  *)
(* not the platform's key set pairing the run key with its companion       *)
(* (`pairing`), pins or not the workspace's companion (`pin`), requires    *)
(* post-quantum signatures or not (`require`), and pins or not the         *)
(* customer's key (`custKey`). No CI identity is pinned here: `audit.tla`  *)
(* covers that pin, and the two together.                                  *)
(***************************************************************************)
RowIds == {"latest", "contributing"}
Kinds  == {"keyless", "cdsse"}

Rows == [
    kind  : Kinds,
    sigBy : OptKey,                \* who made the row's ML-DSA signature
    over  : {"own", "other"},      \* over its own results hash (PAE), or another's
    claim : OptKey,                \* the key the row says signed it, and carries
    dsse  : {"valid", "invalid"},  \* a DSSE row: its ECDSA signature over its PAE,
                                   \* by the pinned customer key, bound to the run
    ws    : {"pinned", "other"}    \* the workspace the package's unsigned fields name
]

\* Only a DSSE row has a DSSE signature.
RowSpace == {r \in Rows : r.kind # "cdsse" => r.dsse = "valid"}

Auditors == [pin : BOOLEAN, pairing : BOOLEAN, require : BOOLEAN, custKey : BOOLEAN]

Packages == [aud : Auditors, rows : [RowIds -> RowSpace]]

\* The artifact a row's own post-quantum check reads: a DSSE row's bundle
\* (step 5 of its verification, paired with the pin: the pin is the key set
\* the auditor holds for the workspace), any other row's `post_quantum`
\* record (paired by the platform's key set).
RowArtifact(r, aud) ==
    LET trusted == IF r.kind = "cdsse" THEN aud.pin /\ ~M("pin_not_paired")
                   ELSE aud.pairing
    IN [require   |-> aud.require,
        trusted   |-> trusted,
        companion |-> IF trusted THEN KP ELSE NOKEY,
        holds     |-> r.kind # "cdsse" /\ aud.pairing,
        named     |-> NOKEY,
        sigBy     |-> r.sigBy,
        sigOver   |-> IF r.over = "own" THEN "msg" ELSE "other",
        kid       |-> r.claim,
        embedded  |-> r.claim,
        algOk     |-> TRUE]

\* A row's own check: a DSSE row, latest or contributing, only with its
\* bundle verified against the pinned customer key; a row that key did not
\* sign only where no key is pinned; then its post-quantum check.
RowOwn(x, p) ==
    LET r == p.rows[x] IN
    IF r.kind = "cdsse"
    THEN \/ (x = "contributing" /\ M("contrib_dsse_unchecked"))
         \/ p.aud.custKey /\ r.dsse = "valid" /\ Accept(RowArtifact(r, p.aud))
    ELSE /\ (~p.aud.custKey \/ M("key_pin_not_everywhere"))
         /\ Accept(RowArtifact(r, p.aud))

\* `cli._workspace_pq_pin_failure` on one row: the pinned key's signature
\* over the row's own message, the row's copy of the key hashing to the pin.
PinOK(r) == r.sigBy = KP /\ r.over = "own" /\ r.claim = KP

Checked(p) ==
    {x \in RowIds :
        /\ (x = "latest" \/ ~M("pin_latest_only"))
        /\ (p.rows[x].ws = "pinned" \/ ~M("pin_reads_metadata"))}

PinAccept(p) == ~p.aud.pin \/ \A x \in Checked(p) : PinOK(p.rows[x])

\* What the audit command accepts of the package's runs.
PackageAccept(p) == (\A x \in RowIds : RowOwn(x, p)) /\ PinAccept(p)

Genuine(r) == r.sigBy = KP /\ r.over = "own" /\ r.claim = KP

(***************************************************************************)
(* The two specifications: no step changes what was received.             *)
(***************************************************************************)
VARIABLES art, pkg
vars == <<art, pkg>>

DefaultArt == [require |-> FALSE, trusted |-> FALSE, companion |-> NOKEY, holds |-> FALSE,
               named |-> NOKEY, sigBy |-> NOKEY, sigOver |-> "msg", kid |-> NOKEY,
               embedded |-> NOKEY, algOk |-> TRUE]
DefaultRow == [kind |-> "keyless", sigBy |-> KP, over |-> "own", claim |-> KP,
               dsse |-> "valid", ws |-> "pinned"]
DefaultPkg == [aud |-> [pin |-> FALSE, pairing |-> FALSE, require |-> FALSE, custKey |-> FALSE],
               rows |-> [x \in RowIds |-> DefaultRow]]

Init_artifact == art \in ArtifactSpace /\ pkg = DefaultPkg
Init_package  == art = DefaultArt /\ pkg \in Packages
Next          == UNCHANGED vars

Spec_artifact == Init_artifact /\ [][Next]_vars
Spec_package  == Init_package /\ [][Next]_vars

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
(* Properties of the package.                                              *)
(***************************************************************************)
\* Under the pin, every run row of an accepted package, latest and
\* contributing, of every kind, carries the pinned companion's signature
\* over its own message.
PinEveryRow ==
    pkg.aud.pin /\ PackageAccept(pkg) =>
        \A x \in RowIds : pkg.rows[x].sigBy = KP /\ pkg.rows[x].over = "own"

\* With the requirement on, every run row of an accepted package carries
\* the genuine companion's signature over its own message.
PackageRequireMeansCompanion ==
    pkg.aud.require /\ PackageAccept(pkg) =>
        \A x \in RowIds : pkg.rows[x].sigBy = KP /\ pkg.rows[x].over = "own"

\* A customer DSSE row of an accepted package, latest or contributing, has
\* its ECDSA signature verified against the pinned customer key.
DsseRowVerified ==
    PackageAccept(pkg) =>
        \A x \in RowIds : pkg.rows[x].kind = "cdsse" =>
            pkg.aud.custKey /\ pkg.rows[x].dsse = "valid"

\* Where the auditor pins the customer's key, every run row of an accepted
\* package is signed with it, latest and contributing.
PinnedKeyOnEveryRow ==
    pkg.aud.custKey /\ PackageAccept(pkg) =>
        \A x \in RowIds : pkg.rows[x].kind = "cdsse" /\ pkg.rows[x].dsse = "valid"

\* A package of genuine runs signed with the customer's key is accepted
\* under both pins, whatever the requirement and with no platform key set:
\* the pin is the key set the auditor holds for the workspace.
GenuinePinnedAccepted ==
    /\ pkg.aud.pin /\ pkg.aud.custKey
    /\ \A x \in RowIds :
          /\ pkg.rows[x].kind = "cdsse" /\ pkg.rows[x].dsse = "valid"
          /\ Genuine(pkg.rows[x])
    => PackageAccept(pkg)

\* The verdict reads nothing the package says of its workspace.
PinReadsNoMetadata ==
    \A x \in RowIds, w \in {"pinned", "other"} :
        PackageAccept(pkg) = PackageAccept([pkg EXCEPT !.rows[x].ws = w])

(***************************************************************************)
(* Witnesses: each must be reachable (TLC finds it violated).              *)
(***************************************************************************)
\* A genuine dual-signed artifact is accepted with the requirement on.
WitDual == ~(Accept(art) /\ art.require)
\* A classically signed artifact is accepted where the auditor allowed it.
WitClassical == ~(Accept(art) /\ art.sigBy = NOKEY)
\* A package passes the pin with the requirement on.
WitPackagePass == ~(pkg.aud.pin /\ pkg.aud.require /\ PackageAccept(pkg))
=============================================================================
