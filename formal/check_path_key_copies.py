"""The committed path-key file is PathKeyCopies.tla's.

``PathKeyCopiesProofs.tla`` proves the module's properties; this checker ties
the shipped functions to its actions. It walks the module's states, each held
as a real file with real keys: every holder's command is run there through
``mipiti_verify.path_key``, whether it is refused must be as the module says,
and the file it writes must list exactly what the module's does. A hand edit
or a merge puts together lines and a seal of files written before, byte for
byte, or with a byte of a copy changed.

With one machine and CI and two keys the walk is every state of
``PathKeyCopies.cfg``, and their number must be TLC's. Two machines and CI
with three keys are walked four actions deep. In every state the properties
are asked of the real files too: no key is in the text in clear, a holder
opens exactly what the module says, a key made to shut a machine out opens
for it in no file ever written, and CI's secret gives no approval key. Then
regressions, each of which must be caught.

Run from the repository root: ``python formal/check_path_key_copies.py``.
"""

from __future__ import annotations

import base64
import contextlib
import itertools
import os
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

# No keychain of whoever runs this is read.
os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.fail.Keyring"

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from mipiti_verify import machine_keys, path_key as K  # noqa: E402
from mipiti_verify.code_refs import RefError  # noqa: E402

CI = "ci"
#: TLC's count for PathKeyCopies.cfg.
STATES = 6752
#: A line: its keys, the one in use, and whether its copies open.
NONE = (frozenset(), 0, True)


class Mismatch(Exception):
    pass


class Party:
    """The machines and CI, with real secrets."""

    def __init__(self, machines) -> None:
        self.machines, self.names = tuple(machines), (*machines, CI)
        self.env = {m: {machine_keys.MACHINE.env_key: base64.b64encode(os.urandom(64)).decode()}
                    for m in machines}
        # A directory that holds no key: whoever runs this may have one.
        self.env[CI] = {machine_keys.CI_ENV_KEY: machine_keys.new_ci_key()[0],
                        "XDG_CONFIG_HOME": os.path.join(os.path.dirname(__file__), "no-such-directory")}
        self.private = {n: machine_keys.load_unlocking_key(e) for n, e in self.env.items()}
        self.public = {n: p.public_key().public_bytes_raw() for n, p in self.private.items()}


class State:
    """A state of the module, and the real files it stands for."""

    def __init__(self, made, lines, seal, written, barred, keys) -> None:
        self.made, self.lines, self.seal = made, lines, seal
        self.written = written  # the module's file -> the real one
        self.barred = barred
        self.keys = keys        # number -> the real key

    @property
    def id(self):
        return self.made, self.lines, self.seal, frozenset(self.written), self.barred

    def line(self, party, name):
        return self.lines[party.names.index(name)]

    def file(self, party):
        """The real file: the one written, where the seal is its own, else each
        line, and the seal, from one written before."""
        holders, sealed = [], self.written[self.seal]
        for i, name in enumerate(party.names):
            keys, use, ok = self.lines[i]
            whole = (keys, use, True)
            if whole == NONE:
                holders.append(K.Holder(name, party.public[name]))
                continue
            source = sealed if self.seal[i] == whole else next(
                f for m, f in self.written.items() if m[i] == whole)
            holders.append(source.named(name) if ok else _damaged(source.named(name)))
        return K.KeyFile(tuple(holders), sealed.seal)


def _damaged(holder):
    (key_id, copy), *rest = holder.copies
    return replace(holder, copies=((key_id, copy[:-1] + bytes([copy[-1] ^ 1])), *rest))


def _open(party, holder) -> bool:
    return all(_refused(lambda i=i, c=c: K._opened(i, c, party.private[holder.name],
                                                   holder.public)) is not None
               for i, c in holder.copies)


def _read(party, real, numbers):
    """The module's file for a real one, read back from its text."""
    held = {h.name: h for h in K.parse(K.rewritten("", real)).holders}
    lines = []
    for name in party.names:
        h = held.get(name)
        if h is None or not h.copies:
            lines.append(NONE)
        else:
            lines.append((frozenset(numbers[k] for k in h.keys), numbers[h.keys[0]],
                          _open(party, h)))
    return tuple(lines)


def _refused(run):
    try:
        return run()
    except RefError:
        return None


def _expect(ok, what):
    if not ok:
        raise Mismatch(what)


def _steps(party, s, max_key):
    """The commands in ``s``, each run for real: the states they lead to."""
    held, out = s.file(party), []
    opens = {n for n in party.names if s.line(party, n)[0] and s.seal == s.lines}
    numbers = {key.key_id: n for n, key in s.keys.items()}

    def landed(what, real, lines, barred, made):
        """The command wrote what the module says, or refused as it does."""
        _expect((real is None) == (lines is None), f"{what} in {s.id}: "
                f"{'refused' if real is None else 'done'}")
        if real is None:
            return
        keys = dict(s.keys)
        if made != s.made:
            fresh = {k for h in real.holders for k in h.keys} - set(numbers)
            _expect(len(fresh) == 1, f"{what} in {s.id}: {len(fresh)} new keys")
            # The key itself, as whoever ran the command opens it.
            keys[made] = next(k for k in K.open_keys(real, party.private[what[1]]).keys
                              if k.key_id in fresh)
        now = _read(party, real, {k.key_id: n for n, k in keys.items()})
        _expect(now == lines, f"{what} in {s.id}: {now}, not {lines}")
        text = K.rewritten("", real)
        clear = text.encode() + b"".join(
            base64.b64decode(w.rpartition(":")[2]) for w in text.split() if w.count(":")
            and not w.endswith(":"))
        _expect(not any(k.raw in clear or k.raw.hex().encode() in clear or
                        base64.b64encode(k.raw) in clear for k in keys.values()),
                f"{what} in {s.id}: a key in clear")
        out.append(State(made, lines, lines, {**s.written, lines: s.written.get(lines, real)},
                         barred, keys))

    for a in party.names:
        i, mine, private = party.names.index(a), s.line(party, a), party.private[a]
        keys = _refused(lambda: K.open_keys(held, private))
        _expect((keys is not None) == (a in opens), f"{a} opening {s.id}")
        if keys is not None:
            _expect([numbers[k.key_id] for k in keys.keys][0] == mine[1]
                    and {numbers[k.key_id] for k in keys.keys} == mine[0], f"{a}'s keys {s.id}")
        for n in range(1, len(party.names) + 1):
            for to in itertools.combinations(party.names, n):
                landed(("give", a, to), _refused(lambda: K.give(held, private, to)),
                       tuple(mine if name in to else s.lines[j]
                             for j, name in enumerate(party.names)) if a in opens else None,
                       s.barred - {(k, t) for k in mine[0] for t in to}, s.made)

        def anew(gone=""):
            k = s.made + 1
            return tuple(NONE if name == gone or not s.lines[j][0] else (mine[0] | {k}, k, True)
                         for j, name in enumerate(party.names))

        if s.made < max_key:
            for gone in ("", *party.names):
                landed(("rotate", a, gone), _refused(lambda: K.rotate(held, private, gone)),
                       anew(gone) if a in opens and gone != a else None,
                       s.barred | ({(s.made + 1, gone)} if gone else frozenset()), s.made + 1)
            if s.seal != s.lines:
                settles = mine[0] and mine[2] and all(line[0] <= mine[0] for line in s.lines)
                landed(("settle", a, ""),
                       _refused(lambda: K.rotate(held, private, confirmed=True)),
                       anew() if settles else None,
                       frozenset(b for b in s.barred if not s.line(party, b[1])[0]), s.made + 1)
        for k, key in s.keys.items():
            landed(("retire", a, k), _refused(lambda: K.retire(held, private, key.key_id)),
                   tuple((line[0] - {k}, *line[1:]) for line in s.lines)
                   if a in opens and k in mine[0] and k != mine[1] else None, s.barred, s.made)
        _expect(i < len(party.machines) or _refused_key(party.env[a]), f"{a} approves")
    return out


def _refused_key(env) -> bool:
    try:
        machine_keys.load_approval_key(env)
        return False
    except machine_keys.NoMachineKey:
        return True


def _edits(party, s):
    """Every file a merge or a hand can leave: the module's Edit."""
    choices = []
    for i in range(len(party.names)):
        whole = {NONE, *(f[i] for f in s.written)}
        choices.append(sorted(whole | {(*line[:2], False) for line in whole if line[0]}, key=str))
    for lines in itertools.product(*choices):
        for seal in s.written:
            yield State(s.made, lines, seal, s.written, s.barred, s.keys)


def _barred_open_nothing(party, s):
    """A key made to shut a holder out, tried with its real secret on its
    line of every file ever written."""
    for real in s.written.values():
        for number, name in s.barred:
            holder = next((h for h in real.holders if h.name == name), None)
            _expect(holder is None or s.keys[number].key_id not in holder.keys,
                    f"{name} was given key {number}, which shut it out")


def walk(machines, max_key, depth=None) -> int:
    """How many states were walked; ``Mismatch`` where the code and the
    module part."""
    party = Party(machines)
    seen, edge = {}, []
    for m in party.machines:
        held = K.start(m, party.public[m])
        key = K.open_keys(held, party.private[m]).keys[0]
        lines = _read(party, held, {key.key_id: 1})
        _expect(lines == tuple((frozenset({1}), 1, True) if n == m else NONE for n in party.names),
                f"start: {lines}")
        first = State(1, lines, lines, {lines: held}, frozenset(), {1: key})
        seen[first.id] = first
        edge.append(first)
    while edge and depth != 0:
        after = []
        for s in edge:
            _barred_open_nothing(party, s)
            for t in itertools.chain(_steps(party, s, max_key), _edits(party, s)):
                if t.id not in seen:
                    seen[t.id] = t
                    after.append(t)
        edge = after
        depth = None if depth is None else depth - 1
    return len(seen)


# --- regressions -----------------------------------------------------------------

_ROTATE, _APPROVAL = K.rotate, machine_keys.load_approval_key


def _clear(key, public):
    return key.key_id, key.raw.ljust(K._COPY_BYTES, b"\0")


def _keeps_removed(held, private, without="", confirmed=False):
    return _ROTATE(held, private, "", confirmed)


def _no_new_key(held, private, without="", confirmed=False):
    if not without:
        return _ROTATE(held, private, without, confirmed)
    keys = K.open_keys(held, private)
    return K._sealed([h for h in held.holders if h.name != without], keys)


def _ci_approves(env=None):
    text = (env or {}).get(machine_keys.CI_ENV_KEY)
    if text:
        return Ed25519PrivateKey.from_private_bytes(
            base64.b64decode(text.removeprefix(machine_keys.CI_PREFIX))[:32])
    return _APPROVAL(env)


def _settles_unasked(held, private, without="", confirmed=False):
    return _ROTATE(held, private, without, True)


def _order_unsealed(holders, keys):
    """A seal that leaves the public keys out: a swapped one passes."""
    return K.hmac.new(keys.keys[0].raw, b"".join(
        h.name.encode() for h in holders if h.copies), "sha256").digest()


def _copies_unsealed(holders, keys):
    """A seal over which keys each has, and not over the copies."""
    return K.hmac.new(keys.keys[0].raw, "\n".join(sorted(
        " ".join([h.name, h.key_id, *h.keys]) for h in holders if h.copies)).encode(),
        "sha256").digest()


def _keeps_copies(holder, keys):
    held = dict(holder.copies)
    return replace(holder, copies=tuple(
        (k.key_id, held[k.key_id]) if k.key_id in held else K._copy(k, holder.public)
        for k in keys.keys))


MUTANTS = {
    "copies_unsealed": lambda: (patch.object(K, "_seal_of", _copies_unsealed),),
    "damaged_kept": lambda: (patch.object(K, "_given", _keeps_copies),),
    "clear_committed": lambda: (
        patch.object(K, "_copy", _clear),
        patch.object(K, "_opened", lambda i, copy, private, public: K.PathKey(
            copy[:K.KEY_BYTES]))),
    "removed_given": lambda: (patch.object(K, "rotate", _keeps_removed),),
    "remove_without_rotation": lambda: (patch.object(K, "rotate", _no_new_key),),
    "seal_unchecked": lambda: (patch.object(K, "is_whole", lambda held, private: True),),
    "seal_names_only": lambda: (patch.object(K, "_seal_of", _order_unsealed),),
    "settled_unasked": lambda: (patch.object(K, "rotate", _settles_unasked),),
    "ci_approves": lambda: (patch.object(machine_keys, "load_approval_key", _ci_approves),),
}


def _swapped_key() -> None:
    """A public key replaced in a line, which no state above holds: the file
    opens for nobody, so no rotation hands the newcomer a key unasked."""
    party = Party(("ann", "bob"))
    held = K.give(K.waiting(K.start("ann", party.public["ann"]), "bob", party.public["bob"]),
                  party.private["ann"], ["bob"])
    eve = Party(("eve",)).public["eve"]
    swapped = replace(held, holders=(held.holders[0], replace(held.holders[1], public=eve)))
    _expect(_refused(lambda: K.open_keys(swapped, party.private["ann"])) is None
            and _refused(lambda: K.rotate(swapped, party.private["ann"])) is None,
            "a swapped public key passes")


def problems(quick: bool) -> list[str]:
    try:
        _swapped_key()
        found = 2 * walk(("ann",), 2)  # Whether ann has approved a check: twice the states.
        _expect(found == STATES, f"{found} states, TLC has {STATES}")
        if not quick:
            print(f"one machine and CI: {found} states, TLC's")
            print(f"two machines and CI, four actions deep: {walk(('ann', 'bob'), 3, 4)} files")
    except (Mismatch, RefError) as e:
        return [str(e)[:600]]
    return []


def main() -> int:
    found, caught = problems(quick=False), 0
    for name, patches in MUTANTS.items():
        with contextlib.ExitStack() as stack:
            for p in patches():
                stack.enter_context(p)
            if problems(quick=True):
                caught += 1
            else:
                found.append(f"regression {name} was not caught")
    print(f"path key copies: {caught}/{len(MUTANTS)} regressions caught, {len(found)} problems")
    for p in found:
        print("  " + p)
    if not found:
        print("ONLY THOSE LISTED OPEN THE PATH KEY")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
