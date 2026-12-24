"""A machine's key is found, made and refused as OneMachineKey.tla says.

``OneMachineKeyProofs.tla`` proves the module's properties; this checker ties
``mipiti_verify.machine_keys`` to its actions. It walks every state of
``OneMachineKey.cfg`` with a real key file and a keychain that answers, is
silent (it raises, as a locked one does) or is absent. In each, the shipped
command that uses the key and the one that makes it are run: what they find,
refuse and leave behind must be the module's. The number of states must be
TLC's. Then two regressions, each of which must be caught.

Run from the repository root: ``python formal/check_one_machine_key.py``.
"""

from __future__ import annotations

import base64
import contextlib
import os
import sys
import tempfile
from collections import deque
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from mipiti_verify import machine_keys as M  # noqa: E402

#: TLC's count for OneMachineKey.cfg.
STATES = 33
SAYS = ("answers", "silent", "absent")
KEYS = {"k1": bytes([1]) * 64, "k2": bytes([2]) * 64}
NAMES = {raw: name for name, raw in KEYS.items()}


# --- the module, transcribed --------------------------------------------------------
#
# A state: (chain, file, says, made, used, worked, gone); a key is its name or None.

def found(state) -> tuple:
    chain, file, says = state[:3]
    if says == "answers" and chain:
        return ("key", chain) if file in (None, chain) else ("refused", None)
    if file:
        return ("key", file)
    return ("refused", None) if says == "silent" else ("none", None)


def _work(state, key, chain, file):
    _c, _f, says, made, used, worked, gone = state
    held = frozenset(k for k in (chain, file) if k)
    return (chain, file, says, made | {key}, used | {key},
            worked | {(key, held)} if says == "answers" else worked,
            gone or says == "absent")


def used_state(state):
    return _work(state, found(state)[1], state[0], state[1])


def made_state(state, key, written):
    chain, file, says = state[:3]
    return _work(state, key, key, file) if says == "answers" and written \
        else _work(state, key, chain, key)


def steps(state):
    for says in SAYS:
        yield (*state[:2], says, *state[3:])
    what = found(state)[0]
    if what == "key":
        yield used_state(state)
    if what == "none":
        for key in KEYS.keys() - state[3]:
            for written in (True, False):
                yield made_state(state, key, written)


def states() -> list:
    empty = frozenset()
    seen = {(None, None, says, empty, empty, empty, False) for says in SAYS}
    queue = deque(seen)
    while queue:
        for t in steps(queue.popleft()):
            if t not in seen:
                seen.add(t)
                queue.append(t)
    return sorted(seen, key=repr)


# --- the shipped code in a state ----------------------------------------------------

class Keychain:
    def __init__(self, key, says, written=True) -> None:
        self.held = base64.b64encode(KEYS[key]).decode() if key else None
        self.says, self.written = says, written

    def get_password(self, _service, _account):
        if self.says == "silent":
            raise RuntimeError("locked")
        return self.held

    def set_password(self, _service, _account, value) -> None:
        if self.says == "silent" or not self.written:
            raise RuntimeError("not written")
        self.held = value


class Machine:
    """A machine in a state, its key file under ``top``."""

    def __init__(self, top: str, state, written=True) -> None:
        chain, file, says = state[:3]
        self.env = {"XDG_CONFIG_HOME": top}
        self.path = M.MACHINE.file_path(self.env)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.unlink(missing_ok=True)
        if file:
            self.path.write_text(base64.b64encode(KEYS[file]).decode() + "\n")
            self.path.chmod(0o600)
        self.keychain = Keychain(chain, says, written)
        self.ring = None if says == "absent" else self.keychain

    def holds(self) -> tuple:
        file = self.path.read_text() if self.path.exists() else None
        return tuple(NAMES[base64.b64decode(t)] if t else None
                     for t in (self.keychain.held, file))

    def find(self) -> tuple:
        with patch.object(M, "_keyring", lambda: self.ring):
            try:
                return ("key", NAMES[M.MACHINE.load(self.env)[0]])
            except M.NoMachineKey:
                return ("none", None)
            except M.MachineKeyError:
                return ("refused", None)

    def make(self, key) -> bool:
        with patch.object(M, "_keyring", lambda: self.ring), \
                patch.object(M.os, "urandom", lambda n: KEYS[key][:n]):
            try:
                return bool(M.ensure_machine_key(self.env))
            except M.MachineKeyError:
                return False


def check(top: str) -> tuple:
    problems, cases, every = [], 0, states()
    for state in every:
        cases += 1
        shown = f"keychain {state[2]} holding {state[0]}, file {state[1]}"
        want, machine = found(state), Machine(top, state)
        got = machine.find()
        if got != want:
            problems.append(f"{shown}: found {got}, the module {want}")
        if machine.holds() != state[:2]:
            problems.append(f"{shown}: looking for the key changed what is held")
        for key in sorted(KEYS.keys() - state[3]):
            for written in (True, False):
                cases += 1
                machine = Machine(top, state, written)
                made = machine.make(key)
                after = made_state(state, key, written)[:2] if want[0] == "none" else state[:2]
                if made != (want[0] == "none") or machine.holds() != after:
                    problems.append(f"{shown}: asked to make {key}: made {made}, then held "
                                    f"{machine.holds()}, the module {after}")
                elif made and machine.find() != ("key", key):
                    problems.append(f"{shown}: the key made is not the one found")
    if len(every) != STATES:
        problems.append(f"{len(every)} states, TLC's {STATES}")
    return len(every), cases, problems


# --- regressions --------------------------------------------------------------------

@contextlib.contextmanager
def _mutant(name: str):
    """``silent_is_empty``: a keychain that does not answer holds nothing.
    ``differing_unsaid``: a file holding another key is not looked at."""
    real = M.MachineKey.load

    def load(self, env=None):
        ring = M._keyring()
        if name == "silent_is_empty" and ring is not None and ring.says == "silent":
            with patch.object(M, "_keyring", lambda: None):
                return real(self, env)
        if name == "differing_unsaid" and ring is not None and ring.says == "answers" \
                and ring.held:
            return base64.b64decode(ring.held), "the keychain"
        return real(self, env)
    with patch.object(M.MachineKey, "load", load):
        yield


MUTANTS = ("silent_is_empty", "differing_unsaid")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="one-machine-key-") as top:
        walked, cases, problems = check(top)
        caught = 0
        for name in MUTANTS:
            with _mutant(name):
                if check(top)[2]:
                    caught += 1
                else:
                    problems.append(f"regression {name} was not caught")
    print(f"one machine key: {walked} states, TLC's, {cases} cases; "
          f"{caught}/{len(MUTANTS)} regressions caught, {len(problems)} problems")
    for p in problems[:40]:
        print("  " + p)
    if not problems:
        print("A MACHINE KEEPS THE KEY ITS REPOSITORIES LIST")
    return 1 if problems else 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
