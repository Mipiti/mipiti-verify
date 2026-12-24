"""One secret per machine, and CI's own (``mipiti_verify.machine_keys``)."""

from __future__ import annotations

import base64
import sys

import pytest

from mipiti_verify import machine_keys as M


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "_keyring", lambda: None)
    return {"XDG_CONFIG_HOME": str(tmp_path / "cfg")}


def _raw(private):
    return private.public_key().public_bytes_raw()


def test_both_keys_come_from_the_one_secret_and_neither_is_it(env):
    where = M.ensure_machine_key(env)
    assert M.ensure_machine_key(env) == ""
    seed = base64.b64decode(open(where).read())
    given = {"MIPITI_MACHINE_KEY": base64.b64encode(seed).decode()}
    assert _raw(M.load_opening_key(env)) == _raw(M.load_opening_key(given))
    assert _raw(M.load_approval_key(env)) == _raw(M.load_approval_key(given))
    assert M.load_approval_key(env).private_bytes_raw() not in seed


def test_the_derivation_is_fixed():
    """A known answer: a change of it would lose every approver's key."""
    given = {"MIPITI_MACHINE_KEY": base64.b64encode(bytes(range(64))).decode()}
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    want = HKDF(hashes.SHA256(), 32, None, b"mipiti approval key v1").derive(bytes(range(64)))
    assert M.load_approval_key(given).private_bytes_raw() == want


class _Keychain:
    def __init__(self):
        self.held, self.locked = None, False

    def get_password(self, _service, _account):
        if self.locked:
            raise RuntimeError("locked")
        return self.held

    def set_password(self, _service, _account, value):
        if self.locked:
            raise RuntimeError("locked")
        self.held = value


def test_a_locked_keychain_is_not_an_empty_one(env, monkeypatch):
    ring = _Keychain()
    monkeypatch.setattr(M, "_keyring", lambda: ring)
    assert M.ensure_machine_key(env) == "the keychain"
    listed = _raw(M.load_opening_key(env))
    ring.locked = True
    for ask in (M.ensure_machine_key, M.load_opening_key):
        with pytest.raises(M.MachineKeyError, match="unlock it") as refused:
            ask(env)
        assert not isinstance(refused.value, M.NoMachineKey), "or a second would be made"
    assert not M.MACHINE.file_path(env).exists()
    with pytest.raises(M.MachineKeyError, match="may already hold"):
        M.MACHINE.keep(bytes(64), env)
    ring.locked = False
    assert _raw(M.load_opening_key(env)) == listed


def test_a_machine_with_no_keychain_to_unlock_keeps_its_key_in_a_file(env, monkeypatch):
    """Made while none is seen (the variable the message names), and found
    again beside a keychain that never answers."""
    where = M.ensure_machine_key(env)
    listed = _raw(M.load_opening_key(env))
    ring = _Keychain()
    ring.locked = True
    monkeypatch.setattr(M, "_keyring", lambda: ring)
    assert M.ensure_machine_key(env) == "" and _raw(M.load_opening_key(env)) == listed
    # Beside one that answers with another key, neither is taken for it.
    ring.locked, ring.held = False, base64.b64encode(bytes(64)).decode()
    with pytest.raises(M.MachineKeyError, match="different keys"):
        M.load_opening_key(env)
    ring.held = open(where).read().strip()
    assert _raw(M.load_opening_key(env)) == listed


def test_the_backend_the_message_names_is_none(monkeypatch):
    from keyring.backends import fail
    monkeypatch.setattr("keyring.get_keyring", lambda: fail.Keyring())
    assert M._keyring() is None


def test_a_keychain_that_does_not_load_is_not_an_absent_one(tmp_path, monkeypatch):
    env = {"XDG_CONFIG_HOME": str(tmp_path / "cfg")}

    def broken():
        raise RuntimeError("the backend cannot be loaded")
    monkeypatch.setattr("keyring.get_keyring", broken)
    for ask in (M.ensure_machine_key, M.load_opening_key):
        with pytest.raises(M.MachineKeyError, match="unlock it") as refused:
            ask(env)
        assert not isinstance(refused.value, M.NoMachineKey)
    with pytest.raises(M.MachineKeyError, match="may already hold"):
        M.MACHINE.keep(bytes(64), env)
    # The library in part there is one that does not load; none at all is none.
    monkeypatch.setitem(sys.modules, "keyring.backends", None)
    with pytest.raises(M.MachineKeyError, match="unlock it"):
        M.ensure_machine_key(env)
    assert not M.MACHINE.file_path(env).exists()
    monkeypatch.setitem(sys.modules, "keyring", None)
    assert M._keyring() is None


def test_a_keychain_that_keeps_nothing_is_not_said_to(env, monkeypatch):
    """The library's null backend takes a key and answers none."""
    from keyring.backends import null
    monkeypatch.setattr(M, "_keyring", null.Keyring)
    assert M.ensure_machine_key(env) == str(M.MACHINE.file_path(env))
    assert M.ensure_machine_key(env) == ""


def test_a_secret_of_another_size_is_refused(env):
    for size in (0, 32, 65):
        held = {"MIPITI_MACHINE_KEY": base64.b64encode(bytes(size)).decode() or "="}
        with pytest.raises(M.MachineKeyError):
            M.load_approval_key(held)


def test_cis_secret_opens_and_never_approves(env):
    secret, public = M.new_ci_key()
    assert _raw(M.load_unlocking_key({**env, "MIPITI_CI_KEY": secret})) == public
    # Beside no machine key there is nothing to approve with, and CI's secret
    # given for a machine's is refused.
    with pytest.raises(M.NoMachineKey):
        M.load_approval_key({**env, "MIPITI_CI_KEY": secret})
    for load in (M.load_approval_key, M.load_opening_key):
        with pytest.raises(M.MachineKeyError, match="does not hold"):
            load({**env, "MIPITI_MACHINE_KEY": secret})


def test_the_path_key_is_opened_with_cis_secret_where_there_is_one(env):
    M.ensure_machine_key(env)
    assert _raw(M.load_unlocking_key(env)) == _raw(M.load_opening_key(env))
    secret, public = M.new_ci_key()
    assert _raw(M.load_unlocking_key({**env, "MIPITI_CI_KEY": f"{secret}\n"})) == public
    # One that is no CI key is told, and the machine's is not used instead.
    machine = base64.b64encode(bytes(64)).decode()
    for bad in (machine, secret[:-8], "mipiti-ci-1:!"):
        with pytest.raises(M.MachineKeyError, match="new-ci-key"):
            M.load_unlocking_key({**env, "MIPITI_CI_KEY": bad})
