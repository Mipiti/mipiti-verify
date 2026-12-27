"""The platform's post-quantum signatures: ML-DSA-87 (FIPS 204) beside its
ECDSA P-256 ones.

A Mipiti instance with a post-quantum key signs each artifact twice, and an
artifact so signed is accepted only when both signatures verify. Two things
stop a stripped ML-DSA signature from turning a new artifact into an old,
classically signed one:

- the key set the auditor trusts (the instance's JWKS, or its anchors in the
  public Rekor log) names, on each ECDSA key, the ML-DSA key paired with it
  (its *companion*); a signature by an ECDSA key that has one is refused
  without the companion's;
- where the artifact has signed content of its own (a manifest, a signed
  payload), that content names the ML-DSA key too, and the ECDSA signature
  covers the name, so a stripped signature is refused with no key set at
  all.

An artifact signed before the instance had a post-quantum key carries the
ECDSA signature alone and is reported as classically signed.

Where the ML-DSA key comes from matters to what a pass means. A key from the
trusted key set holds against a break of either algorithm alone. A key the
artifact carries itself, named by content the ECDSA signature covers, holds
against a break of ML-DSA but rests on ECDSA for which key it is; a key the
artifact carries that nothing names is reported as unpinned. With the
requirement on (:data:`REQUIRE`), only a key the trusted set holds or pairs
is accepted (:attr:`Check.anchored`).
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from typing import Optional

#: The algorithm the platform's post-quantum signatures use.
ML_DSA_87 = "ML-DSA-87"

#: Whether an artifact is accepted only with an ML-DSA-87 signature that
#: verifies under an anchored key (:attr:`Check.anchored`), so nothing an ECDSA
#: break alone could forge is accepted: not a classically signed artifact, and
#: not one whose ML-DSA key only the artifact itself names or carries (an
#: ECDSA forger writes that name and signs with a key of their own). On unless
#: turned off: the command line sets it on every run (``--allow-classical``
#: turns it off), and a program calling these checks directly starts with it
#: on too. ``formal/AuditPostQuantum.tla`` states the rule.
REQUIRE = {"on": True}

#: What a check found.
DUAL = "dual"            # both signatures verify
CLASSICAL = "classical"  # ECDSA alone, and nothing requires more
FAILED = "failed"        # a signature is missing, mismatched or invalid
UNCHECKED = "unchecked"  # a signature nothing requires, by a key not held here


def fingerprint(raw_public_key: bytes) -> str:
    """The hex SHA-256 of a raw ML-DSA public key: the kid the platform
    publishes it under."""
    return hashlib.sha256(raw_public_key).hexdigest()


def _b64(value: str) -> bytes:
    """Decode base64 or base64url, padded or not."""
    text = value.strip()
    text += "=" * (-len(text) % 4)
    if "-" in text or "_" in text:
        return base64.urlsafe_b64decode(text)
    return base64.b64decode(text, validate=True)


def verify(raw_public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Whether ``signature`` is an ML-DSA-87 signature of ``message`` by the
    raw public key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa

    try:
        key = mldsa.MLDSA87PublicKey.from_public_bytes(raw_public_key)
        key.verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


@dataclass
class TrustedKeys:
    """The post-quantum half of a key set the auditor trusts.

    ``companions`` maps an ECDSA kid to the kid of its ML-DSA companion;
    ``keys`` maps an ML-DSA kid to its raw public key. ``source`` names where
    they came from, for the report."""

    source: str
    companions: dict = field(default_factory=dict)
    keys: dict = field(default_factory=dict)

    def companion_of(self, ecdsa_kid: str) -> str:
        return self.companions.get(ecdsa_kid, "") if ecdsa_kid else ""

    @classmethod
    def from_jwks(cls, jwks: dict, source: str) -> "TrustedKeys":
        """From a JWKS: each EC key's ``x_mipiti_pq_companion``, each AKP key
        of ``alg`` ML-DSA-87 by its kid. A key whose kid is not the
        fingerprint of its own bytes is ignored: a kid is a claim about the
        key, checked here."""
        trusted = cls(source=source)
        for k in jwks.get("keys", []) if isinstance(jwks, dict) else []:
            if not isinstance(k, dict):
                continue
            kid = k.get("kid")
            if not isinstance(kid, str):
                continue
            if k.get("kty") == "EC" and isinstance(k.get("x_mipiti_pq_companion"), str):
                trusted.companions[kid] = k["x_mipiti_pq_companion"]
            elif k.get("kty") == "AKP" and k.get("alg") == ML_DSA_87 and isinstance(k.get("pub"), str):
                try:
                    raw = _b64(k["pub"])
                except ValueError:
                    continue
                if fingerprint(raw) == kid:
                    trusted.keys[kid] = raw
        return trusted

    @classmethod
    def from_anchor_manifests(cls, manifests: list, source: str) -> "TrustedKeys":
        """From signing-key anchor manifests, each already verified against
        the anchoring identity: an EC manifest's ``pq_companion``, an AKP
        manifest's key."""
        trusted = cls(source=source)
        for m in manifests:
            if not isinstance(m, dict) or not isinstance(m.get("kid"), str):
                continue
            if m.get("kty") == "EC" and isinstance(m.get("pq_companion"), str):
                trusted.companions[m["kid"]] = m["pq_companion"]
            elif m.get("kty") == "AKP" and m.get("alg") == ML_DSA_87 and isinstance(m.get("pub"), str):
                try:
                    raw = _b64(m["pub"])
                except ValueError:
                    continue
                if fingerprint(raw) == m["kid"]:
                    trusted.keys[m["kid"]] = raw
        return trusted

    @classmethod
    def pinned(cls, raw_public_key: bytes, ecdsa_kid: str, source: str) -> "TrustedKeys":
        """A key the auditor holds, as the companion of the ECDSA key they
        hold beside it (``ecdsa_kid`` empty when they hold none)."""
        kid = fingerprint(raw_public_key)
        return cls(source=source, companions={ecdsa_kid: kid} if ecdsa_kid else {},
                   keys={kid: raw_public_key})


@dataclass
class Check:
    status: str
    detail: str = ""
    #: The ML-DSA kid the signature was checked under.
    kid: str = ""
    #: Where its key came from.
    key_source: str = ""
    #: Whether something other than the artifact's own copy named the key:
    #: the trusted key set, or content the ECDSA signature covers.
    pinned: bool = False
    #: Whether the key that verified is one an ECDSA forger cannot choose: the
    #: trusted key set holds it, or pairs it with the ECDSA key. A key named
    #: only by the artifact (its own copy, or content its ECDSA signature
    #: covers) is not.
    anchored: bool = False

    @property
    def failed(self) -> bool:
        return self.status == FAILED


def check(message: bytes, *, require: Optional[bool] = None, **kwargs) -> Check:
    """:func:`_check`, with :data:`REQUIRE` (or ``require``, where the caller
    decides) turning into a failure anything an ECDSA break alone could forge:
    a classically signed or unchecked artifact, and one whose verifying
    ML-DSA-87 key is not anchored."""
    result = _check(message, **kwargs)
    required = REQUIRE["on"] if require is None else require
    if required and result.status in (CLASSICAL, UNCHECKED):
        return Check(FAILED, "no verifying ML-DSA-87 signature, and a classically "
                             f"signed artifact is refused ({result.detail}); "
                             "--allow-classical accepts it on its ECDSA signature",
                     kid=result.kid)
    if required and result.status == DUAL and not result.anchored:
        return Check(FAILED, "the ML-DSA-87 signature verifies, but under a key only "
                             f"the artifact names ({result.key_source}), which an ECDSA "
                             "forger could write with a key of their own; pin the key "
                             "(the key set that publishes it, or --expected-workspace-pq-key "
                             "for a workspace's), or --allow-classical accepts it on its "
                             "ECDSA signature", kid=result.kid, key_source=result.key_source)
    return result


def _check(message: bytes, *, ecdsa_kid: str = "", signature_b64: str = "",
          kid: str = "", algorithm: str = "", named: Optional[dict] = None,
          trusted: Optional[TrustedKeys] = None, embedded_key_b64: str = "") -> Check:
    """Check the ML-DSA signature an artifact carries over ``message``.

    ``ecdsa_kid`` is the ECDSA key whose signature over the same artifact
    verified; ``signature_b64``, ``kid`` and ``algorithm`` are the ML-DSA
    signature and what the artifact says of it; ``named`` is the
    ``post_quantum`` object of content the ECDSA signature covers, when the
    artifact has such content; ``trusted`` is the auditor's key set;
    ``embedded_key_b64`` is a key the artifact carries.

    The ML-DSA key required is the one the content names, else the companion
    the trusted set publishes for ``ecdsa_kid``; the two must agree where
    both are known. With one required, a missing signature fails (a stripped
    signature), as does one under another key or one that does not verify.
    With none required and no signature, the artifact is classically signed;
    with none required and a signature by a key neither the trusted set nor
    the artifact holds, the signature is left unchecked (never stricter than
    reading the artifact as classically signed).
    """
    named_kid = ""
    if named is not None:
        if not isinstance(named, dict) or named.get("algorithm") != ML_DSA_87 \
                or not isinstance(named.get("key_fingerprint"), str):
            return Check(FAILED, "the signed content names a post-quantum key in a "
                                 "form this verifier does not know")
        named_kid = named["key_fingerprint"]
    companion = trusted.companion_of(ecdsa_kid) if trusted is not None else ""
    if named_kid and companion and named_kid != companion:
        return Check(FAILED, f"the signed content names post-quantum key {named_kid[:16]}…, "
                             f"but {trusted.source} pairs the signing key with "
                             f"{companion[:16]}…")
    required = named_kid or companion

    if not signature_b64:
        if required:
            why = ("its signed content names a post-quantum key" if named_kid else
                   f"its ECDSA key has a post-quantum companion in {trusted.source}")
            return Check(FAILED, f"no ML-DSA-87 signature, though {why}: a stripped "
                                 "signature is refused", kid=required)
        if trusted is None:
            # No key set to say whether this ECDSA key has a companion: an
            # artifact signed before the cutover and one an ECDSA break forged
            # under a key that has one look the same here.
            return Check(CLASSICAL, "signed with ECDSA alone; no trusted key set was "
                                    "consulted to say whether its key has a post-quantum "
                                    "companion, so post-quantum protection is not "
                                    "established (use the JWKS, the anchors, or "
                                    "--platform-pq-pubkey)")
        return Check(CLASSICAL, "signed with ECDSA alone (before the post-quantum key)")
    if algorithm and algorithm != ML_DSA_87:
        return Check(FAILED, f"post-quantum signature algorithm {algorithm!r} is not "
                             f"{ML_DSA_87}")
    if kid and required and kid != required:
        return Check(FAILED, f"the ML-DSA-87 signature is by key {kid[:16]}…, not the "
                             f"required {required[:16]}…", kid=kid)
    kid = kid or required

    raw, source, from_set = b"", "", False
    if trusted is not None and kid in trusted.keys:
        raw, source, from_set = trusted.keys[kid], trusted.source, True
    elif embedded_key_b64:
        try:
            candidate = _b64(embedded_key_b64)
        except ValueError:
            return Check(FAILED, "the artifact's post-quantum public key is not base64",
                         kid=kid)
        if kid and fingerprint(candidate) != kid:
            return Check(FAILED, "the artifact's post-quantum public key is not the key "
                                 "its fingerprint names", kid=kid)
        raw, source, kid = candidate, "the artifact's own copy", fingerprint(candidate)
    if not raw:
        where = trusted.source if trusted is not None else "any trusted key set"
        if not required:
            # Nothing requires a post-quantum signature of this artifact, so
            # one whose key is not held here is left unchecked, as the
            # artifact would read with none: never stricter than classical.
            return Check(UNCHECKED, f"its key {kid[:16] or '?'}… is not in {where} and "
                                    "the artifact carries no copy; checked as classically "
                                    "signed", kid=kid)
        return Check(FAILED, f"post-quantum key {kid[:16] or '?'}… is not in {where}"
                             " and the artifact carries no copy of it", kid=kid)
    try:
        signature = _b64(signature_b64)
    except ValueError:
        return Check(FAILED, "the ML-DSA-87 signature is not base64", kid=kid)
    if not verify(raw, signature, message):
        return Check(FAILED, "the ML-DSA-87 signature does not verify", kid=kid,
                     key_source=source)
    return Check(DUAL, kid=kid, key_source=source,
                 pinned=bool(required) or source != "the artifact's own copy",
                 anchored=from_set or bool(companion and kid == companion))
