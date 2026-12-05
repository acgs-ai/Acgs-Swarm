"""C36 regression tests: Bittensor wire authentication.

Every test is phrased as an invalid-input regression: the forged, unbound, or
misconfigured input must be rejected.  Structural checks run without bittensor;
real-signature paths use ``pytest.importorskip("bittensor")``.
"""

from __future__ import annotations

import os
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from constitutional_swarm.bittensor.synapse_adapter import (
    GovernanceDeliberation,
    deliberation_to_bt,
)
from constitutional_swarm.bittensor.synapses import DeliberationSynapse

_REQUEST_FIELDS = (
    "task_id",
    "task_dag_json",
    "constitution_hash",
    "domain",
    "required_capabilities",
    "deadline_seconds",
    "escalation_type",
    "impact_score",
    "impact_vector",
    "context",
    "request_timestamp",
)

_CONSTITUTION = (
    "name: c36-wire-test\nrules:\n"
    "  - id: safety\n"
    "    text: Preserve safety and explain governance decisions\n"
    "    severity: high\n"
    "    hardcoded: false\n"
)


def _constitution_file(tmp_path) -> str:  # type: ignore[no-untyped-def]
    path = tmp_path / "c36-constitution.yaml"
    path.write_text(_CONSTITUTION, encoding="utf-8")
    return str(path)


def _dispatched(constitution_hash: str = "c" * 64) -> GovernanceDeliberation:
    return deliberation_to_bt(
        DeliberationSynapse(
            task_id="c36-task",
            task_dag_json='{"goal":"original case"}',
            constitution_hash=constitution_hash,
            domain="governance",
            required_capabilities=("judgment",),
            deadline_seconds=60,
            escalation_type="context_sensitivity",
            impact_score=0.5,
            impact_vector={"safety": 0.5},
            context="original case text",
            timestamp=1_700_000_000.0,
        )
    )


def _response_ns(dispatched, *, axon_hotkey="miner-a", miner_uid="miner-a", **overrides):  # type: ignore[no-untyped-def]
    fields = {name: getattr(dispatched, name) for name in _REQUEST_FIELDS}
    fields.update(
        judgment="approve",
        reasoning="bounded",
        artifact_hash="artifact",
        dna_valid=True,
        dna_violations=[],
        dna_latency_ns=0,
        miner_uid=miner_uid,
        miner_constitution_hash=dispatched.constitution_hash,
        response_timestamp=1.0,
        response_protocol_version=2,
        response_signer_hotkey=miner_uid,
        response_signature="0x00",
        request_content_hash=dispatched.request_content_hash,
        error_message=None,
        axon=SimpleNamespace(hotkey=axon_hotkey, nonce=1, uuid="u", signature="0x00"),
        dendrite=SimpleNamespace(hotkey="validator-hk"),
    )
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _load_deploy():  # type: ignore[no-untyped-def]
    import importlib.util
    from pathlib import Path

    script_path = Path(__file__).parents[1] / "scripts" / "testnet_deploy.py"
    spec = importlib.util.spec_from_file_location("c36_testnet_deploy", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _stub_crypto(monkeypatch):  # type: ignore[no-untyped-def]
    import constitutional_swarm.bittensor.synapse_adapter as adapter

    calls: list[str] = []
    monkeypatch.setattr(
        adapter, "verify_axon_response_signature", lambda *_a, **_k: calls.append("axon")
    )
    monkeypatch.setattr(
        adapter, "verify_judgment_response_signature", lambda *_a, **_k: calls.append("body")
    )
    return calls


# ---------------------------------------------------------------------------
# bittensor-dendrite-1: one library authenticator; the client drops failures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"axon": SimpleNamespace(hotkey="")}, "authenticated hotkey"),
        ({"axon": None}, "authenticated hotkey"),
        ({"axon_hotkey": "attacker"}, "does not match request target"),
        ({"miner_uid": "victim"}, "miner_uid"),
        ({"miner_uid": ""}, "miner_uid"),
        ({"request_content_hash": "forged"}, "dispatched request"),
    ],
)
def test_c36_authenticate_response_rejects_unbound_identity_or_request(
    monkeypatch, overrides, message
):
    from constitutional_swarm.bittensor.synapse_adapter import authenticate_response

    calls = _stub_crypto(monkeypatch)
    dispatched = _dispatched()
    response = _response_ns(dispatched, **overrides)
    with pytest.raises(ValueError, match=message):
        authenticate_response(
            response,
            dispatched=dispatched,
            expected_axon_hotkey="miner-a",
            expected_dendrite_hotkey="validator-hk",
        )
    assert calls == [], "structural rejection must precede signature verification"


def test_c36_authenticate_response_requires_both_signature_checks(monkeypatch):
    from constitutional_swarm.bittensor.synapse_adapter import authenticate_response

    calls = _stub_crypto(monkeypatch)
    dispatched = _dispatched()
    judgment = authenticate_response(
        _response_ns(dispatched, axon_hotkey="  MINER-A‍ ", miner_uid="miner-a"),
        dispatched=dispatched,
        expected_axon_hotkey="miner-a",
        expected_dendrite_hotkey="validator-hk",
    )
    assert calls == ["axon", "body"]
    assert judgment.miner_uid == "miner-a"
    assert judgment.task_id == dispatched.task_id


@pytest.mark.asyncio
async def test_c36_network_client_drops_unauthenticated_spoofed_response(tmp_path):
    from constitutional_swarm.bittensor.dendrite_client import ValidatorDendriteClient

    client = ValidatorDendriteClient(constitution_path=_constitution_file(tmp_path))
    spoof = GovernanceDeliberation(
        task_id="spoof",
        task_dag_json="{}",
        constitution_hash=client.constitution_hash,
        domain="d",
        judgment="approve",
        miner_uid="victim-miner",
        miner_constitution_hash=client.constitution_hash,
    )
    client._wallet = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="validator-hk"))
    client._dendrite = AsyncMock(return_value=[spoof])
    client._metagraph = SimpleNamespace(axons=[SimpleNamespace(hotkey="attacker-hk")])
    judgments = await client.query_miners(
        DeliberationSynapse(
            task_id="spoof",
            task_dag_json="{}",
            constitution_hash=client.constitution_hash,
            domain="d",
        )
    )
    assert judgments == []


@pytest.mark.asyncio
async def test_c36_network_client_fails_closed_on_response_count_mismatch(tmp_path, monkeypatch):
    from constitutional_swarm.bittensor.dendrite_client import ValidatorDendriteClient

    _stub_crypto(monkeypatch)
    client = ValidatorDendriteClient(constitution_path=_constitution_file(tmp_path))
    client._wallet = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="validator-hk"))
    dispatched_holder: dict[str, GovernanceDeliberation] = {}

    async def fake_dendrite(*, axons, synapse, timeout):
        del axons, timeout
        dispatched_holder["syn"] = synapse
        return [GovernanceDeliberation(**synapse.model_dump())]

    client._dendrite = fake_dendrite
    client._metagraph = SimpleNamespace(
        axons=[SimpleNamespace(hotkey="miner-a"), SimpleNamespace(hotkey="miner-b")]
    )
    judgments = await client.query_miners(
        DeliberationSynapse(
            task_id="count",
            task_dag_json="{}",
            constitution_hash=client.constitution_hash,
            domain="d",
        )
    )
    assert judgments == []


@pytest.mark.asyncio
async def test_c36_network_client_without_local_dendrite_hotkey_fails_closed(tmp_path):
    from constitutional_swarm.bittensor.dendrite_client import ValidatorDendriteClient

    client = ValidatorDendriteClient(constitution_path=_constitution_file(tmp_path))
    response = GovernanceDeliberation(
        task_id="nohk",
        task_dag_json="{}",
        constitution_hash=client.constitution_hash,
        domain="d",
        judgment="approve",
        miner_uid="miner-a",
        miner_constitution_hash=client.constitution_hash,
    )
    client._wallet = None
    client._dendrite = AsyncMock(return_value=[response])
    client._metagraph = SimpleNamespace(axons=[SimpleNamespace(hotkey="miner-a")])
    judgments = await client.query_miners(
        DeliberationSynapse(
            task_id="nohk",
            task_dag_json="{}",
            constitution_hash=client.constitution_hash,
            domain="d",
        )
    )
    assert judgments == []


@pytest.mark.asyncio
async def test_c36_testnet_script_routes_through_library_authenticator(monkeypatch):
    import constitutional_swarm.bittensor.synapse_adapter as adapter

    deploy = _load_deploy()
    assert not hasattr(deploy, "_verify_axon_response_signature"), (
        "response authentication must live only in the library"
    )
    seen: dict[str, object] = {}

    class Sentinel(Exception):
        pass

    def recorder(response, **kwargs):
        seen.update(kwargs, response=response)
        raise Sentinel

    monkeypatch.setattr(adapter, "authenticate_response", recorder)
    synapse = DeliberationSynapse(
        task_id="script",
        task_dag_json="{}",
        constitution_hash="c" * 64,
        domain="d",
    )
    response = object()
    with pytest.raises(Sentinel):
        await deploy._record_authenticated_response(
            response,
            expected_hotkey="miner-a",
            expected_dendrite_hotkey="validator-hk",
            authorized_identities={"miner-a"},
            validator=None,
            owner=None,
            case=SimpleNamespace(synapse=synapse),
            peer_routes={},
        )
    assert seen["response"] is response
    assert seen["expected_axon_hotkey"] == "miner-a"
    assert seen["expected_dendrite_hotkey"] == "validator-hk"
    assert seen["dispatched"].request_content_hash == synapse.content_hash


@pytest.mark.asyncio
async def test_c36_testnet_script_rejects_unauthorized_target_before_authentication(
    monkeypatch,
):
    import constitutional_swarm.bittensor.synapse_adapter as adapter

    deploy = _load_deploy()
    monkeypatch.setattr(
        adapter,
        "authenticate_response",
        lambda *_a, **_k: pytest.fail("unauthorized target reached authentication"),
    )
    with pytest.raises(ValueError, match="not authorized"):
        await deploy._record_authenticated_response(
            object(),
            expected_hotkey="untrusted",
            expected_dendrite_hotkey="validator-hk",
            authorized_identities={"miner-a"},
            validator=None,
            owner=None,
            case=SimpleNamespace(synapse=None),
            peer_routes={},
        )


# ---------------------------------------------------------------------------
# bittensor-wire-1: every request field the miner consumes is bound
# ---------------------------------------------------------------------------


def test_c36_transport_hash_fields_cover_every_consumed_request_field():
    assert set(GovernanceDeliberation.required_hash_fields) >= set(_REQUEST_FIELDS)


@pytest.mark.parametrize(
    ("field", "forged"),
    [
        ("context", "attacker rewritten case text"),
        ("domain", "finance"),
        ("deadline_seconds", 0),
        ("impact_vector", {"safety": 1.0}),
        ("escalation_type", "forged"),
        ("impact_score", 99.0),
        ("required_capabilities", ["other"]),
    ],
)
def test_c36_signed_response_bytes_bind_request_context(field, forged):
    from constitutional_swarm.bittensor.synapse_adapter import (
        canonical_judgment_response_bytes,
    )

    dispatched = _dispatched()
    original = canonical_judgment_response_bytes(_response_ns(dispatched))
    tampered = canonical_judgment_response_bytes(_response_ns(dispatched, **{field: forged}))
    assert original != tampered
    assert original.startswith(b"constitutional-swarm.bittensor-judgment-response.v2\x00")


@pytest.mark.parametrize(
    ("field", "forged"),
    [
        ("context", "attacker rewritten case text"),
        ("deadline_seconds", 0),
        ("impact_vector", {"safety": 1.0}),
    ],
)
def test_c36_authenticate_response_rejects_tampered_request_context(monkeypatch, field, forged):
    from constitutional_swarm.bittensor.synapse_adapter import authenticate_response

    calls = _stub_crypto(monkeypatch)
    dispatched = _dispatched()
    with pytest.raises(ValueError, match="dispatched request"):
        authenticate_response(
            _response_ns(dispatched, **{field: forged}),
            dispatched=dispatched,
            expected_axon_hotkey="miner-a",
            expected_dendrite_hotkey="validator-hk",
        )
    assert calls == []


def test_c36_judgment_response_rejects_legacy_protocol_version():
    from constitutional_swarm.bittensor.synapse_adapter import (
        JUDGMENT_RESPONSE_PROTOCOL_VERSION,
        verify_judgment_response_signature,
    )

    assert JUDGMENT_RESPONSE_PROTOCOL_VERSION == 2
    response = _response_ns(_dispatched(), response_protocol_version=1)
    with pytest.raises(ValueError, match="protocol version"):
        verify_judgment_response_signature(
            response,
            expected_signer_hotkey="miner-a",
            expected_dendrite_hotkey="validator-hk",
        )


def test_c36_request_binding_rejects_non_finite_values():
    from constitutional_swarm.bittensor.synapse_adapter import request_binding_digest

    with pytest.raises(ValueError):
        request_binding_digest(_response_ns(_dispatched(), impact_score=float("nan")))


# ---------------------------------------------------------------------------
# bittensor-axon-1: signing key required unless explicitly opted out
# ---------------------------------------------------------------------------


def test_c36_axon_server_without_signing_key_is_rejected():
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer

    with pytest.raises(ValueError, match="response_signing_key"):
        MinerAxonServer(SimpleNamespace(agent_id="miner-a"))
    with pytest.raises(ValueError, match="response_signing_key"):
        MinerAxonServer(SimpleNamespace(agent_id="miner-a"), allow_unauthenticated=True)


def test_c36_axon_server_rejects_signing_key_for_other_identity():
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer

    with pytest.raises(ValueError, match="agent_id"):
        MinerAxonServer(
            SimpleNamespace(agent_id="miner-a"),
            response_signing_key=SimpleNamespace(ss58_address="miner-b"),
        )
    with pytest.raises(ValueError, match="SS58"):
        MinerAxonServer(
            SimpleNamespace(agent_id="miner-a"),
            response_signing_key=SimpleNamespace(ss58_address=""),
        )


def test_c36_axon_server_unsigned_requires_explicit_opt_in():
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer

    server = MinerAxonServer(SimpleNamespace(agent_id="miner-a"), allow_unsigned_responses=True)
    assert server.miner.agent_id == "miner-a"
    signed = MinerAxonServer(
        SimpleNamespace(agent_id="miner-a"),
        response_signing_key=SimpleNamespace(ss58_address=" MINER-A "),
    )
    assert signed.miner.agent_id == "miner-a"


# ---------------------------------------------------------------------------
# bittensor-adapter-1: a missing miner constitution hash is not agreement
# ---------------------------------------------------------------------------


def test_c36_bt_to_judgment_rejects_missing_miner_constitution_hash():
    from constitutional_swarm.bittensor.synapse_adapter import bt_to_judgment

    response = GovernanceDeliberation(
        task_id="t",
        task_dag_json="{}",
        constitution_hash="requested-hash",
        domain="d",
        judgment="approve",
        miner_uid="miner-a",
    )
    with pytest.raises(ValueError, match="miner_constitution_hash"):
        bt_to_judgment(response)


# ---------------------------------------------------------------------------
# bittensor-dead-2 (miner part)
# ---------------------------------------------------------------------------


def test_c36_miner_has_no_unwired_acceptance_recorders():
    from constitutional_swarm.bittensor.miner import ConstitutionalMiner

    assert not hasattr(ConstitutionalMiner, "record_acceptance")
    assert not hasattr(ConstitutionalMiner, "record_rejection")


# ---------------------------------------------------------------------------
# bench-eval-11: authority keys load through H3
# ---------------------------------------------------------------------------


def _write_authority_keyfile(path) -> None:  # type: ignore[no-untyped-def]
    import json

    path.write_text(
        json.dumps(
            {
                "assigner_id": "c36-assigner",
                "assigner_private_key_hex": "11" * 32,
                "request_signing_private_key_hex": "22" * 32,
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)


def test_c36_authority_keyfile_rejects_hard_linked_secret(tmp_path):
    deploy = _load_deploy()
    keyfile = tmp_path / "authority-keys.json"
    _write_authority_keyfile(keyfile)
    os.link(keyfile, tmp_path / "authority-keys-alias.json")
    with pytest.raises(ValueError, match="authority key file"):
        deploy._load_authority_keys(str(keyfile))


def test_c36_authority_keyfile_rejects_special_mode_bits(tmp_path):
    deploy = _load_deploy()
    keyfile = tmp_path / "authority-keys.json"
    _write_authority_keyfile(keyfile)
    keyfile.chmod(0o1600)
    if os.stat(keyfile).st_mode & 0o1000 == 0:
        pytest.skip("filesystem does not retain the sticky bit")
    with pytest.raises(ValueError, match="authority key file"):
        deploy._load_authority_keys(str(keyfile))


def test_c36_authority_keyfile_still_loads_private_file(tmp_path):
    deploy = _load_deploy()
    keyfile = tmp_path / "authority-keys.json"
    _write_authority_keyfile(keyfile)
    assert deploy._load_authority_keys(str(keyfile)).assigner_id == "c36-assigner"


def test_c36_authority_keys_help_requires_chmod_600(monkeypatch, capsys):
    import sys

    deploy = _load_deploy()
    monkeypatch.setattr(sys, "argv", ["testnet_deploy.py", "validator", "--help"])
    with pytest.raises(SystemExit):
        deploy.main()
    assert "chmod 600" in " ".join(capsys.readouterr().out.split())


# ---------------------------------------------------------------------------
# Real-signature paths (bittensor required)
# ---------------------------------------------------------------------------


def _bt_signed_server(bt, tmp_path):  # type: ignore[no-untyped-def]
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer
    from constitutional_swarm.bittensor.miner import ConstitutionalMiner
    from constitutional_swarm.bittensor.protocol import MinerConfig

    miner_key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())

    async def deliberate(_task, _context, _metadata):
        return "approve", "bounded and compliant"

    miner = ConstitutionalMiner(
        MinerConfig(
            constitution_path=_constitution_file(tmp_path), agent_id=miner_key.ss58_address
        ),
        deliberation_handler=deliberate,
    )
    server = MinerAxonServer(miner, allow_unauthenticated=True, response_signing_key=miner_key)
    return miner_key, server


async def _bt_exchange(server, axon_key, validator_key, dispatched, *, tamper=None):  # type: ignore[no-untyped-def]
    wire = GovernanceDeliberation(**dispatched.model_dump())
    wire.dendrite.hotkey = validator_key.ss58_address
    if tamper is not None:
        tamper(wire)
    response = await server.forward(wire)
    assert response.error_message is None
    nonce, uuid = 424242, "c36-uuid"
    response.axon.hotkey = axon_key.ss58_address
    response.axon.nonce = nonce
    response.axon.uuid = uuid
    message = f"{nonce}.{validator_key.ss58_address}.{axon_key.ss58_address}.{uuid}"
    response.axon.signature = "0x" + axon_key.sign(message).hex()
    return response


@pytest.mark.asyncio
async def test_c36_bt_signed_response_authenticates_and_tampering_is_rejected(tmp_path):
    bt = pytest.importorskip("bittensor")
    from constitutional_swarm.bittensor.synapse_adapter import authenticate_response

    miner_key, server = _bt_signed_server(bt, tmp_path)
    validator_key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    dispatched = _dispatched(server.miner.constitution_hash)
    response = await _bt_exchange(server, miner_key, validator_key, dispatched)

    judgment = authenticate_response(
        response,
        dispatched=dispatched,
        expected_axon_hotkey=miner_key.ss58_address,
        expected_dendrite_hotkey=validator_key.ss58_address,
    )
    assert judgment.judgment == "approve"

    response.judgment = "deny"
    with pytest.raises(ValueError, match="body signature"):
        authenticate_response(
            response,
            dispatched=dispatched,
            expected_axon_hotkey=miner_key.ss58_address,
            expected_dendrite_hotkey=validator_key.ss58_address,
        )


@pytest.mark.asyncio
async def test_c36_bt_relay_rewritten_context_is_rejected(tmp_path):
    bt = pytest.importorskip("bittensor")
    from constitutional_swarm.bittensor.synapse_adapter import authenticate_response

    miner_key, server = _bt_signed_server(bt, tmp_path)
    validator_key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    dispatched = _dispatched(server.miner.constitution_hash)

    def rewrite(wire):  # type: ignore[no-untyped-def]
        wire.context = "attacker rewritten case text"

    response = await _bt_exchange(server, miner_key, validator_key, dispatched, tamper=rewrite)
    with pytest.raises(ValueError, match="dispatched request"):
        authenticate_response(
            response,
            dispatched=dispatched,
            expected_axon_hotkey=miner_key.ss58_address,
            expected_dendrite_hotkey=validator_key.ss58_address,
        )


@pytest.mark.asyncio
async def test_c36_bt_axon_signed_by_other_key_is_rejected(tmp_path):
    bt = pytest.importorskip("bittensor")
    from constitutional_swarm.bittensor.synapse_adapter import authenticate_response

    miner_key, server = _bt_signed_server(bt, tmp_path)
    attacker = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    validator_key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    dispatched = _dispatched(server.miner.constitution_hash)
    response = await _bt_exchange(server, miner_key, validator_key, dispatched)
    message = (
        f"{response.axon.nonce}.{validator_key.ss58_address}.{miner_key.ss58_address}.c36-uuid"
    )
    response.axon.signature = "0x" + attacker.sign(message).hex()
    with pytest.raises(ValueError, match="axon signature"):
        authenticate_response(
            response,
            dispatched=dispatched,
            expected_axon_hotkey=miner_key.ss58_address,
            expected_dendrite_hotkey=validator_key.ss58_address,
        )


@pytest.mark.asyncio
async def test_c36_bt_network_client_admits_only_authenticated_axon(tmp_path):
    bt = pytest.importorskip("bittensor")
    from constitutional_swarm.bittensor.dendrite_client import ValidatorDendriteClient

    miner_key, server = _bt_signed_server(bt, tmp_path)
    validator_key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    client = ValidatorDendriteClient(constitution_path=_constitution_file(tmp_path))
    client._wallet = SimpleNamespace(hotkey=validator_key)
    good_axon = SimpleNamespace(hotkey=miner_key.ss58_address)
    victim_axon = SimpleNamespace(hotkey=validator_key.ss58_address)

    async def fake_dendrite(*, axons, synapse, timeout):
        del timeout
        signed = await _bt_exchange(server, miner_key, validator_key, synapse)
        # Second axon slot replays the same signed response under another identity.
        replay = GovernanceDeliberation(**signed.model_dump())
        replay.axon.hotkey = victim_axon.hotkey
        assert len(axons) == 2
        return [signed, replay]

    client._dendrite = fake_dendrite
    client._metagraph = SimpleNamespace(axons=[good_axon, victim_axon])
    judgments = await client.query_miners(
        DeliberationSynapse(
            task_id="bt-net",
            task_dag_json='{"goal":"x"}',
            constitution_hash=client.constitution_hash,
            domain="governance",
            context="case",
        )
    )
    from constitutional_swarm.mesh.vote_envelope import normalize_voter_id

    assert [j.miner_uid for j in judgments] == [normalize_voter_id(miner_key.ss58_address)]


def test_c36_bt_transport_body_hash_survives_json_round_trip():
    import json

    pytest.importorskip("bittensor")
    syn = deliberation_to_bt(
        DeliberationSynapse(
            task_id="body-hash",
            task_dag_json='{"goal":"x"}',
            constitution_hash="c" * 64,
            domain="governance",
            required_capabilities=("a", "b"),
            impact_score=0.25,
            impact_vector={"safety": 0.5, "privacy": 0.125},
            context="case text",
            timestamp=1_700_000_000.123456,
        )
    )
    # Mirrors the axon: rebuild the synapse from the JSON body and rehash it.
    wire = GovernanceDeliberation(**json.loads(json.dumps(syn.model_dump())))
    assert wire.body_hash == syn.body_hash
    tampered = GovernanceDeliberation(**json.loads(json.dumps(syn.model_dump())))
    tampered.context = "attacker rewritten case text"
    assert tampered.body_hash != syn.body_hash


# ---------------------------------------------------------------------------
# Rework r1: transport verification composed in front of local checks
# ---------------------------------------------------------------------------


def _transport_synapse(**dendrite):  # type: ignore[no-untyped-def]
    fields = {"hotkey": "validator-hk", "signature": "0xsig"}
    fields.update(dendrite)
    return SimpleNamespace(dendrite=SimpleNamespace(**fields), computed_body_hash="h" * 64)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("synapse", "message"),
    [
        (_transport_synapse(hotkey=""), "dendrite hotkey"),
        (_transport_synapse(hotkey=None), "dendrite hotkey"),
        (_transport_synapse(signature=""), "signature is missing"),
        (_transport_synapse(signature=None), "signature is missing"),
        (SimpleNamespace(dendrite=None), "dendrite hotkey"),
    ],
)
async def test_c36_verify_transport_rejects_unsigned_or_anonymous_request(synapse, message):
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer

    async def default_verify(_synapse):  # type: ignore[no-untyped-def]
        pytest.fail("default_verify must not be reached for an unsigned request")

    with pytest.raises(ValueError, match=message):
        await MinerAxonServer.verify_transport(synapse, default_verify)


@pytest.mark.asyncio
async def test_c36_verify_transport_rejects_missing_body_hash_and_propagates_default():
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer

    unsigned_body = _transport_synapse()
    unsigned_body.computed_body_hash = ""
    with pytest.raises(ValueError, match="body hash"):
        await MinerAxonServer.verify_transport(unsigned_body, lambda _s: None)

    calls: list[object] = []

    async def failing_default(synapse):  # type: ignore[no-untyped-def]
        calls.append(synapse)
        raise RuntimeError("Nonce is too old")

    request = _transport_synapse()
    with pytest.raises(RuntimeError, match="Nonce"):
        await MinerAxonServer.verify_transport(request, failing_default)
    assert calls == [request]


def test_c36_attach_to_refuses_axon_without_default_verify():
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer

    server = MinerAxonServer(SimpleNamespace(agent_id="m"), allow_unsigned_responses=True)

    class BareAxon:
        def attach(self, **_handlers):  # type: ignore[no-untyped-def]
            pytest.fail("attach must not happen without default_verify")

    with pytest.raises(ValueError, match="default_verify"):
        server.attach_to(BareAxon())


@pytest.mark.asyncio
async def test_c36_attach_to_verify_fn_always_runs_default_verify():
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer

    server = MinerAxonServer(
        SimpleNamespace(agent_id="m"),
        trusted_validator_hotkeys={"validator-hk"},
        allow_unsigned_responses=True,
    )
    attached: dict[str, object] = {}
    seen: list[object] = []

    class FakeAxon:
        async def default_verify(self, synapse):  # type: ignore[no-untyped-def]
            seen.append(synapse)

        def attach(self, **handlers):  # type: ignore[no-untyped-def]
            attached.update(handlers)

    server.attach_to(FakeAxon())
    request = _transport_synapse()
    await attached["verify_fn"](request)  # type: ignore[operator]
    assert seen == [request]
    assert attached["blacklist_fn"](request) == (False, "trusted validator")  # type: ignore[operator]
    forged = _transport_synapse(hotkey="attacker")
    blocked, _reason = attached["blacklist_fn"](forged)  # type: ignore[operator]
    assert blocked is True


# ---------------------------------------------------------------------------
# Rework r1: bounded deadlines
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("deadline", [0, -1, 86_401, True, 1.5])
def test_c36_miner_rejects_unbounded_or_non_positive_deadline(tmp_path, deadline):
    import asyncio

    from constitutional_swarm.bittensor.miner import ConstitutionalMiner, InvalidDeadlineError
    from constitutional_swarm.bittensor.protocol import MinerConfig

    called: list[str] = []

    async def deliberate(task, _context, _metadata):  # type: ignore[no-untyped-def]
        called.append(task)
        return "approve", "ok"

    miner = ConstitutionalMiner(
        MinerConfig(constitution_path=_constitution_file(tmp_path), agent_id="m"),
        deliberation_handler=deliberate,
    )
    request = DeliberationSynapse(
        task_id="deadline",
        task_dag_json="{}",
        constitution_hash=miner.constitution_hash,
        domain="d",
        deadline_seconds=deadline,  # type: ignore[arg-type]
    )
    with pytest.raises(InvalidDeadlineError):
        asyncio.run(miner.process(request))
    assert called == []


@pytest.mark.asyncio
@pytest.mark.parametrize("deadline", [0, -5, 10**9])
async def test_c36_axon_forward_rejects_invalid_deadline(tmp_path, deadline):
    from constitutional_swarm.bittensor.axon_server import MinerAxonServer
    from constitutional_swarm.bittensor.miner import ConstitutionalMiner
    from constitutional_swarm.bittensor.protocol import MinerConfig

    async def deliberate(_task, _context, _metadata):  # type: ignore[no-untyped-def]
        pytest.fail("handler must not run for an invalid deadline")

    miner = ConstitutionalMiner(
        MinerConfig(constitution_path=_constitution_file(tmp_path), agent_id="m"),
        deliberation_handler=deliberate,
    )
    server = MinerAxonServer(miner, allow_unsigned_responses=True)
    request = GovernanceDeliberation(
        task_id="deadline",
        task_dag_json="{}",
        constitution_hash=miner.constitution_hash,
        domain="d",
        deadline_seconds=deadline,
    )
    response = await server.forward(request)
    assert response.judgment is None
    assert response.error_message is not None
    assert "deadline_seconds" in response.error_message


@pytest.mark.asyncio
async def test_c36_network_client_never_dispatches_zero_deadline(tmp_path):
    from constitutional_swarm.bittensor.dendrite_client import ValidatorDendriteClient

    client = ValidatorDendriteClient(constitution_path=_constitution_file(tmp_path))
    client._wallet = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="validator-hk"))
    sent: list[int] = []

    async def fake_dendrite(*, axons, synapse, timeout):  # type: ignore[no-untyped-def]
        del axons, timeout
        sent.append(synapse.deadline_seconds)
        return []

    client._dendrite = fake_dendrite
    client._metagraph = SimpleNamespace(axons=[])
    await client.query_miners(
        DeliberationSynapse(
            task_id="sub-second",
            task_dag_json="{}",
            constitution_hash=client.constitution_hash,
            domain="d",
        ),
        timeout=0.25,
    )
    assert sent == [1]


# ---------------------------------------------------------------------------
# Rework r1: testnet miner trusted validators, validator count mismatch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["", " , ", None])
def test_c36_testnet_miner_requires_trusted_validators(monkeypatch, raw):
    import argparse

    deploy = _load_deploy()
    monkeypatch.setattr(
        deploy, "_check_bittensor", lambda: pytest.fail("must fail before touching bittensor")
    )
    args = argparse.Namespace(
        constitution="unused.yaml",
        wallet_name="w",
        wallet_hotkey="h",
        netuid=1,
        port=8091,
        capabilities="",
        domains="",
        trusted_validators=raw,
    )
    with pytest.raises(ValueError, match="trusted validator"):
        deploy.cmd_miner(args)


def test_c36_testnet_miner_cli_requires_trusted_validators_flag(monkeypatch, capsys):
    import sys

    deploy = _load_deploy()
    monkeypatch.setattr(sys, "argv", ["testnet_deploy.py", "miner", "--help"])
    with pytest.raises(SystemExit):
        deploy.main()
    assert "--trusted-validators" in capsys.readouterr().out


def test_c36_testnet_validator_discards_round_on_response_count_mismatch(monkeypatch, tmp_path):
    import argparse
    import time

    bt = pytest.importorskip("bittensor")
    import constitutional_swarm.bittensor.synapse_adapter as adapter

    deploy = _load_deploy()
    case = SimpleNamespace(
        synapse=DeliberationSynapse(
            task_id="count-mismatch",
            task_dag_json="{}",
            constitution_hash="c" * 64,
            domain="governance",
        )
    )
    filled = deliberation_to_bt(case.synapse)
    filled.judgment = "approve"
    monkeypatch.setattr(
        adapter,
        "authenticate_response",
        lambda *_a, **_k: pytest.fail("mismatched responses must not be authenticated"),
    )

    class Validator:
        constitution_hash = "c" * 64
        stats: dict[str, int] = {}

        def compute_emission_weights(self):  # type: ignore[no-untyped-def]
            return {}

    class Owner:
        def package_case(self, *_args):  # type: ignore[no-untyped-def]
            return case

    metagraph = SimpleNamespace(
        n=1,
        hotkeys=["miner-a"],
        axons=[SimpleNamespace(hotkey="miner-a")],
        sync=lambda: None,
    )

    class Dendrite:
        def __init__(self, **_kwargs):  # type: ignore[no-untyped-def]
            pass

        async def __call__(self, **_kwargs):  # type: ignore[no-untyped-def]
            return [filled, filled]

    validator_key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(
        deploy,
        "_load_authority_keys",
        lambda _p: SimpleNamespace(
            assigner_id="a", assigner_private_key=object(), request_signing_private_key=object()
        ),
    )
    monkeypatch.setattr(
        deploy,
        "_load_authorized_voter_keys",
        lambda _p: {"miner-a": SimpleNamespace(route=("127.0.0.1", 9000))},
    )
    monkeypatch.setattr(
        deploy, "_build_validator_runtime", lambda *_a, **_k: (Validator(), Owner())
    )
    monkeypatch.setattr(
        bt,
        "Wallet",
        lambda **_k: SimpleNamespace(name="v", hotkey=validator_key, hotkey_str="v"),
    )
    monkeypatch.setattr(
        bt,
        "Subtensor",
        lambda **_k: SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS["test"],
            is_hotkey_registered=lambda **_kw: True,
            metagraph=lambda **_kw: metagraph,
        ),
    )
    monkeypatch.setattr(bt, "Dendrite", Dendrite)
    monkeypatch.setattr(time, "sleep", lambda _s: (_ for _ in ()).throw(KeyboardInterrupt))
    constitution = tmp_path / "constitution.yaml"
    constitution.write_text("name: t\nrules: []\n", encoding="utf-8")
    deploy.cmd_validator(
        argparse.Namespace(
            constitution=str(constitution),
            authorized_voters="unused.json",
            authority_keys="unused.json",
            peers=5,
            quorum=3,
            wallet_name="v",
            wallet_hotkey="v",
            netuid=1,
            epoch_seconds=1,
        )
    )


# ---------------------------------------------------------------------------
# Rework r1: real bittensor axon over localhost HTTP
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_c36_bt_real_axon_enforces_transport_authentication(tmp_path):
    bt = pytest.importorskip("bittensor")
    aiohttp = pytest.importorskip("aiohttp")
    import asyncio
    import socket
    import uuid

    from bittensor.core.dendrite import Dendrite

    from constitutional_swarm.bittensor.axon_server import MinerAxonServer
    from constitutional_swarm.bittensor.miner import ConstitutionalMiner
    from constitutional_swarm.bittensor.protocol import MinerConfig
    from constitutional_swarm.bittensor.synapse_adapter import (
        verify_judgment_response_signature,
    )

    wallet = bt.Wallet(name="c36", hotkey="c36", path=str(tmp_path / "wallets"))
    wallet.create_new_coldkey(overwrite=True, use_password=False, suppress=True)
    wallet.create_new_hotkey(overwrite=True, use_password=False, suppress=True)
    validator = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    attacker = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())

    async def deliberate(_task, _context, _metadata):  # type: ignore[no-untyped-def]
        return "approve", "bounded and compliant"

    miner = ConstitutionalMiner(
        MinerConfig(
            constitution_path=_constitution_file(tmp_path),
            agent_id=wallet.hotkey.ss58_address,
        ),
        deliberation_handler=deliberate,
    )
    server = MinerAxonServer(
        miner,
        trusted_validator_hotkeys={validator.ss58_address},
        response_signing_key=wallet.hotkey,
    )
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    axon = bt.Axon(wallet=wallet, ip="127.0.0.1", external_ip="127.0.0.1", port=port)
    server.attach_to(axon)
    axon.start()
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                await asyncio.sleep(0.05)
        target = SimpleNamespace(ip="127.0.0.1", port=port, hotkey=wallet.hotkey.ss58_address)

        def build(signer, *, claimed_hotkey=None):  # type: ignore[no-untyped-def]
            synapse = _dispatched(miner.constitution_hash)
            requester = SimpleNamespace(
                external_ip="127.0.0.1", uuid=str(uuid.uuid4()), keypair=signer
            )
            synapse = Dendrite.preprocess_synapse_for_request(requester, target, synapse, 12.0)
            if claimed_hotkey is not None:
                synapse.dendrite.hotkey = claimed_hotkey
            return synapse

        async def send(synapse, body=None):  # type: ignore[no-untyped-def]
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"http://127.0.0.1:{port}/GovernanceDeliberation",
                    headers=synapse.to_headers(),
                    json=body if body is not None else synapse.model_dump(),
                ) as reply:
                    payload = await reply.json(content_type=None)
                    return reply.status, payload

        honest = build(validator)
        status, payload = await send(honest)
        assert status == 200, payload
        response = GovernanceDeliberation(**payload)
        assert response.judgment == "approve"
        response.dendrite.hotkey = validator.ss58_address
        verify_judgment_response_signature(
            response,
            expected_signer_hotkey=wallet.hotkey.ss58_address,
            expected_dendrite_hotkey=validator.ss58_address,
        )

        replay_status, _ = await send(honest)
        assert replay_status == 401

        forged_status, _ = await send(build(attacker, claimed_hotkey=validator.ss58_address))
        assert forged_status == 401

        unsigned = build(validator)
        unsigned.dendrite.signature = None
        unsigned_status, _ = await send(unsigned)
        assert unsigned_status == 401

        tampered = build(validator)
        body = tampered.model_dump()
        body["context"] = "attacker rewritten case text"
        tampered_status, tampered_payload = await send(tampered, body)
        assert tampered_status != 200
        assert not (isinstance(tampered_payload, dict) and tampered_payload.get("judgment"))
    finally:
        axon.stop()


@pytest.mark.asyncio
async def test_c36_bt_real_dendrite_client_admits_signed_axon_response(tmp_path, monkeypatch):
    """A real dendrite -> axon round trip must pass ``authenticate_response``.

    bittensor's ``AxonMiddleware.preprocess`` signs the axon routing tuple on a
    header-only synapse that never reaches a 200 OK reply, so the miner must
    sign it on the response itself. Without that, ``ValidatorDendriteClient``
    drops every honest network judgment. Tampered routing tuples and a
    different expected axon hotkey must still be rejected.
    """
    bt = pytest.importorskip("bittensor")
    import asyncio
    import socket

    import bittensor.core.dendrite as bt_dendrite
    import bittensor.utils.networking as bt_networking

    from constitutional_swarm.bittensor.axon_server import MinerAxonServer
    from constitutional_swarm.bittensor.dendrite_client import ValidatorDendriteClient
    from constitutional_swarm.bittensor.miner import ConstitutionalMiner
    from constitutional_swarm.bittensor.protocol import MinerConfig
    from constitutional_swarm.bittensor.synapse_adapter import authenticate_response
    from constitutional_swarm.mesh.vote_envelope import normalize_voter_id

    # Dendrite construction resolves an external IP over the network.
    monkeypatch.setattr(bt_networking, "get_external_ip", lambda: "127.0.0.1")
    for module in (bt_dendrite, getattr(bt_dendrite, "net", None)):
        if module is not None and hasattr(module, "get_external_ip"):
            monkeypatch.setattr(module, "get_external_ip", lambda: "127.0.0.1")

    def make_wallet(name: str):  # type: ignore[no-untyped-def]
        wallet = bt.Wallet(name=name, hotkey=name, path=str(tmp_path / "wallets"))
        wallet.create_new_coldkey(overwrite=True, use_password=False, suppress=True)
        wallet.create_new_hotkey(overwrite=True, use_password=False, suppress=True)
        return wallet

    miner_wallet = make_wallet("c36miner")
    validator_wallet = make_wallet("c36validator")
    impostor = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())

    async def deliberate(_task, _context, _metadata):  # type: ignore[no-untyped-def]
        return "approve", "bounded and compliant"

    constitution_path = _constitution_file(tmp_path)
    miner = ConstitutionalMiner(
        MinerConfig(
            constitution_path=constitution_path,
            agent_id=miner_wallet.hotkey.ss58_address,
        ),
        deliberation_handler=deliberate,
    )
    server = MinerAxonServer(
        miner,
        trusted_validator_hotkeys={validator_wallet.hotkey.ss58_address},
        response_signing_key=miner_wallet.hotkey,
    )
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    axon = bt.Axon(wallet=miner_wallet, ip="127.0.0.1", external_ip="127.0.0.1", port=port)
    server.attach_to(axon)
    axon.start()

    def target(hotkey: str):  # type: ignore[no-untyped-def]
        return bt.AxonInfo(
            version=1,
            ip="127.0.0.1",
            port=port,
            ip_type=4,
            hotkey=hotkey,
            coldkey=miner_wallet.coldkeypub.ss58_address,
        )

    def case(task_id: str) -> DeliberationSynapse:
        return DeliberationSynapse(
            task_id=task_id,
            task_dag_json='{"goal":"original case"}',
            constitution_hash=miner.constitution_hash,
            domain="governance",
            required_capabilities=("judgment",),
            deadline_seconds=60,
            escalation_type="context_sensitivity",
            impact_score=0.5,
            impact_vector={"safety": 0.5},
            context="original case text",
            timestamp=1_700_000_000.0,
        )

    async def query(axon_info, task_id: str):  # type: ignore[no-untyped-def]
        client = ValidatorDendriteClient(
            constitution_path,
            wallet=validator_wallet,
            metagraph=SimpleNamespace(axons=[axon_info]),
        )
        try:
            return await client.query_miners(case(task_id), timeout=10.0)
        finally:
            await client._dendrite.aclose_session()  # type: ignore[union-attr]

    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                await asyncio.sleep(0.05)

        judgments = await query(target(miner_wallet.hotkey.ss58_address), "c36-honest")
        assert len(judgments) == 1
        assert judgments[0].judgment == "approve"
        assert judgments[0].miner_uid == normalize_voter_id(miner_wallet.hotkey.ss58_address)

        # The routing signature on a real 200 reply stays strict: any change to
        # the signed tuple, or a different expected axon, is rejected.
        dispatched = _dispatched(miner.constitution_hash)
        dendrite = bt.Dendrite(wallet=validator_wallet)
        try:
            (wire,) = await dendrite(
                axons=[target(miner_wallet.hotkey.ss58_address)],
                synapse=dispatched,
                timeout=10.0,
            )
        finally:
            await dendrite.aclose_session()
        assert wire.axon.status_code == 200
        expected = {
            "dispatched": dispatched,
            "expected_axon_hotkey": miner_wallet.hotkey.ss58_address,
            "expected_dendrite_hotkey": validator_wallet.hotkey.ss58_address,
        }
        assert authenticate_response(wire, **expected).judgment == "approve"
        for field, value in (("uuid", "c36-other-uuid"), ("nonce", wire.axon.nonce + 1)):
            tampered = wire.model_copy(deep=True)
            setattr(tampered.axon, field, value)
            with pytest.raises(ValueError, match="response axon signature is invalid"):
                authenticate_response(tampered, **expected)
        with pytest.raises(ValueError, match="does not match request target"):
            authenticate_response(
                wire, **{**expected, "expected_axon_hotkey": impostor.ss58_address}
            )
    finally:
        axon.stop()


# ---------------------------------------------------------------------------
# testnet_deploy: SDK surface, on-chain result checking, registration guard
# ---------------------------------------------------------------------------


def test_c36_testnet_deploy_only_uses_sdk_names_that_exist():
    """The script must not call SDK names the installed bittensor lacks."""
    import re
    from pathlib import Path

    bt = pytest.importorskip("bittensor")
    source = (Path(__file__).parents[1] / "scripts" / "testnet_deploy.py").read_text(
        encoding="utf-8"
    )
    used = set(re.findall(r"\bbt\.([A-Za-z_]+)\(", source))
    assert {"Wallet", "Subtensor", "Axon", "Dendrite"} <= used
    missing = sorted(name for name in used if not hasattr(bt, name))
    assert missing == []


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (True, None),
        (False, "the SDK reported failure"),
        (SimpleNamespace(success=True, message="ok"), None),
        (SimpleNamespace(success=False, message="insufficient balance"), "insufficient balance"),
        (SimpleNamespace(success=False, message=""), "the SDK reported failure"),
        ((True, ""), None),
        ((False, "rate limited"), "rate limited"),
        (None, "unrecognised result type NoneType"),
        (7, "unrecognised result type int"),
    ],
)
def test_c36_extrinsic_failure_reads_success_not_truthiness(result, expected):
    assert _load_deploy()._extrinsic_failure(result) == expected


def test_c36_extrinsic_failure_detects_failed_real_extrinsic_response():
    pytest.importorskip("bittensor")
    types = pytest.importorskip("bittensor.core.types")
    response_type = getattr(types, "ExtrinsicResponse", None)
    if response_type is None:
        pytest.skip("installed bittensor predates ExtrinsicResponse")
    deploy = _load_deploy()
    assert deploy._extrinsic_failure(response_type(success=False, message="boom")) == "boom"
    assert deploy._extrinsic_failure(response_type(success=True, message="ok")) is None


_C36_ENDPOINTS = {
    "test": "wss://test.finney.opentensor.ai:443",
    "local": "ws://127.0.0.1:9944",
}
_C36_MAINNET = "wss://entrypoint-finney.opentensor.ai:443"


def _c36_wallet():  # type: ignore[no-untyped-def]
    return SimpleNamespace(
        name="w",
        hotkey=SimpleNamespace(ss58_address="hk"),
        coldkeypub=SimpleNamespace(ss58_address="ck"),
    )


def test_c36_ensure_registered_skips_paid_registration_when_already_registered():
    deploy = _load_deploy()
    subtensor = SimpleNamespace(
        chain_endpoint=_C36_ENDPOINTS["test"],
        is_hotkey_registered=lambda **_kw: True,
        register=lambda **_kw: pytest.fail("must not pay to register twice"),
    )
    deploy._ensure_registered(subtensor, _c36_wallet(), 1, SimpleNamespace(yes=False), "test")


def test_c36_ensure_registered_exits_when_registration_fails(capsys):
    deploy = _load_deploy()
    queried: dict[str, object] = {}

    def is_registered(**kwargs):  # type: ignore[no-untyped-def]
        queried.update(kwargs)
        return False

    subtensor = SimpleNamespace(
        chain_endpoint=_C36_ENDPOINTS["test"],
        is_hotkey_registered=is_registered,
        register=lambda **_kw: SimpleNamespace(success=False, message="insufficient balance"),
    )
    with pytest.raises(SystemExit) as excinfo:
        deploy._ensure_registered(subtensor, _c36_wallet(), 7, SimpleNamespace(yes=True), "test")
    assert excinfo.value.code == 1
    assert queried == {"hotkey_ss58": "hk", "netuid": 7}
    out = capsys.readouterr().out
    assert "insufficient balance" in out
    assert "Registered on metagraph" not in out


def test_c36_ensure_registered_requires_confirmation_before_signing(monkeypatch, capsys):
    deploy = _load_deploy()
    monkeypatch.setattr(deploy.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    subtensor = SimpleNamespace(
        chain_endpoint=_C36_ENDPOINTS["test"],
        is_hotkey_registered=lambda **_kw: False,
        register=lambda **_kw: pytest.fail("must not sign without confirmation"),
    )
    with pytest.raises(SystemExit):
        deploy._ensure_registered(subtensor, _c36_wallet(), 1, SimpleNamespace(), "test")
    assert "--yes" in capsys.readouterr().out


@pytest.mark.parametrize(("answer", "proceeds"), [("yes", True), ("y", False), ("", False)])
def test_c36_confirm_signing_needs_explicit_yes_on_a_tty(monkeypatch, answer, proceeds):
    deploy = _load_deploy()
    monkeypatch.setattr(deploy.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _prompt: answer)
    if proceeds:
        deploy._confirm_signing(SimpleNamespace(yes=False), "do a thing")
    else:
        with pytest.raises(SystemExit):
            deploy._confirm_signing(SimpleNamespace(yes=False), "do a thing")


def test_c36_cmd_register_reports_failed_subnet_registration(monkeypatch, capsys):
    """A failed ExtrinsicResponse is truthy; the command must still exit non-zero."""
    import argparse

    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(bt, "Wallet", lambda **_kw: _c36_wallet())
    monkeypatch.setattr(
        bt,
        "Subtensor",
        lambda **_kw: SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS["test"],
            register_subnet=lambda **_k: SimpleNamespace(success=False, message="no funds"),
        ),
    )
    args = argparse.Namespace(wallet_name="w", wallet_hotkey="h", yes=True)
    with pytest.raises(SystemExit) as excinfo:
        deploy.cmd_register(args)
    assert excinfo.value.code == 1
    out = capsys.readouterr().out
    assert "no funds" in out
    assert "registered successfully" not in out


def test_c36_register_subcommand_wires_yes_flag_through_main(monkeypatch, capsys):
    """--yes must reach the handler through the real argparse dispatcher."""
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(deploy.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    calls: list[str] = []
    monkeypatch.setattr(bt, "Wallet", lambda **_kw: _c36_wallet())
    monkeypatch.setattr(
        bt,
        "Subtensor",
        lambda **_kw: SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS["test"],
            register_subnet=lambda **_k: calls.append("signed") or True,
        ),
    )
    base = ["testnet_deploy.py", "register", "--wallet-name", "w", "--wallet-hotkey", "h"]
    monkeypatch.setattr(deploy.sys, "argv", base)
    with pytest.raises(SystemExit) as excinfo:
        deploy.main()
    assert excinfo.value.code == 1
    assert "--yes" in capsys.readouterr().out
    assert calls == []
    monkeypatch.setattr(deploy.sys, "argv", [*base, "--yes"])
    deploy.main()
    assert calls == ["signed"]


def _c36_miner_argv(tmp_path, *extra):  # type: ignore[no-untyped-def]
    constitution = tmp_path / "constitution.yaml"
    constitution.write_text("name: t\nrules: []\n", encoding="utf-8")
    return [
        "testnet_deploy.py",
        "miner",
        "--wallet-name",
        "w",
        "--wallet-hotkey",
        "h",
        "--constitution",
        str(constitution),
        "--netuid",
        "1",
        "--trusted-validators",
        "validator-hk",
        *extra,
    ]


def test_c36_miner_main_exits_before_signing_when_unregistered_and_unconfirmed(
    monkeypatch, tmp_path, capsys
):
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(deploy.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(
        bt, "Wallet", lambda **_kw: SimpleNamespace(name="w", hotkey=key, hotkey_str="h")
    )
    monkeypatch.setattr(
        bt,
        "Subtensor",
        lambda **_kw: SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS["test"],
            is_hotkey_registered=lambda **_k: False,
            register=lambda **_k: pytest.fail("must not sign without confirmation"),
            serve_axon=lambda **_k: pytest.fail("must not publish an unregistered axon"),
        ),
    )
    monkeypatch.setattr(bt, "Axon", lambda **_kw: pytest.fail("must not build an axon"))
    monkeypatch.setattr(deploy.sys, "argv", _c36_miner_argv(tmp_path))
    with pytest.raises(SystemExit) as excinfo:
        deploy.main()
    assert excinfo.value.code == 1
    assert "--yes" in capsys.readouterr().out


def test_c36_miner_main_exits_when_axon_publication_fails(monkeypatch, tmp_path, capsys):
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    started: list[str] = []

    class Axon:
        async def default_verify(self, _synapse):  # type: ignore[no-untyped-def]
            return None

        def attach(self, **_handlers):  # type: ignore[no-untyped-def]
            return None

        def start(self):  # type: ignore[no-untyped-def]
            started.append("start")

    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(
        bt, "Wallet", lambda **_kw: SimpleNamespace(name="w", hotkey=key, hotkey_str="h")
    )
    monkeypatch.setattr(
        bt,
        "Subtensor",
        lambda **_kw: SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS["test"],
            is_hotkey_registered=lambda **_k: True,
            serve_axon=lambda **_k: SimpleNamespace(success=False, message="rate limited"),
        ),
    )
    monkeypatch.setattr(bt, "Axon", lambda **_kw: Axon())
    monkeypatch.setattr(deploy.sys, "argv", _c36_miner_argv(tmp_path, "--yes"))
    with pytest.raises(SystemExit) as excinfo:
        deploy.main()
    assert excinfo.value.code == 1
    out = capsys.readouterr().out
    assert "rate limited" in out
    assert "Axon serving" not in out
    assert started == []


def test_c36_ensure_registered_exits_cleanly_when_status_lookup_fails(capsys):
    deploy = _load_deploy()

    def boom(**_kw):  # type: ignore[no-untyped-def]
        raise ConnectionError("rpc down")

    subtensor = SimpleNamespace(
        chain_endpoint=_C36_ENDPOINTS["test"],
        is_hotkey_registered=boom,
        register=lambda **_kw: pytest.fail("must not sign when status is unknown"),
    )
    with pytest.raises(SystemExit) as excinfo:
        deploy._ensure_registered(subtensor, _c36_wallet(), 1, SimpleNamespace(yes=True), "test")
    assert excinfo.value.code == 1
    assert "rpc down" in capsys.readouterr().out


@pytest.mark.parametrize("network", ["test", "local"])
def test_c36_register_main_passes_selected_network_to_subtensor(monkeypatch, network):
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    seen: list[object] = []

    def subtensor(**kwargs):  # type: ignore[no-untyped-def]
        seen.append(kwargs)
        return SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS[kwargs["network"]], register_subnet=lambda **_k: True
        )

    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(bt, "Wallet", lambda **_kw: _c36_wallet())
    monkeypatch.setattr(bt, "Subtensor", subtensor)
    argv = ["testnet_deploy.py", "register", "--wallet-name", "w", "--wallet-hotkey", "h", "--yes"]
    monkeypatch.setattr(deploy.sys, "argv", [*argv, "--network", network])
    deploy.main()
    assert seen == [{"network": network}]


def test_c36_register_main_defaults_to_testnet(monkeypatch):
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    seen: list[object] = []

    def subtensor(**kwargs):  # type: ignore[no-untyped-def]
        seen.append(kwargs)
        return SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS[kwargs["network"]], register_subnet=lambda **_k: True
        )

    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(bt, "Wallet", lambda **_kw: _c36_wallet())
    monkeypatch.setattr(bt, "Subtensor", subtensor)
    monkeypatch.setattr(
        deploy.sys,
        "argv",
        ["testnet_deploy.py", "register", "--wallet-name", "w", "--wallet-hotkey", "h", "--yes"],
    )
    deploy.main()
    assert seen == [{"network": "test"}]


@pytest.mark.parametrize(
    "network", ["finney", "archive", "wss://entrypoint-finney.opentensor.ai:443"]
)
@pytest.mark.parametrize("command", ["register", "miner", "validator"])
def test_c36_main_rejects_mainnet_and_custom_endpoints(monkeypatch, tmp_path, command, network):
    deploy = _load_deploy()
    monkeypatch.setattr(
        deploy, "_check_bittensor", lambda: pytest.fail("must reject before touching bittensor")
    )
    argv = ["testnet_deploy.py", command, "--wallet-name", "w", "--wallet-hotkey", "h"]
    if command != "register":
        argv += ["--constitution", str(tmp_path / "c.yaml"), "--netuid", "1"]
    monkeypatch.setattr(deploy.sys, "argv", [*argv, "--network", network])
    with pytest.raises(SystemExit) as excinfo:
        deploy.main()
    assert excinfo.value.code == 2


@pytest.mark.parametrize("handler", ["cmd_register", "cmd_miner", "cmd_validator"])
def test_c36_handlers_reject_mainnet_even_when_argparse_is_bypassed(monkeypatch, handler):
    import argparse

    deploy = _load_deploy()
    monkeypatch.setattr(
        deploy, "_check_bittensor", lambda: pytest.fail("must reject before touching bittensor")
    )
    args = argparse.Namespace(
        network="finney", wallet_name="w", wallet_hotkey="h", trusted_validators="validator-hk"
    )
    with pytest.raises(ValueError, match="unsupported network"):
        getattr(deploy, handler)(args)


def test_c36_miner_main_uses_localnet_and_names_it_in_the_prompt(monkeypatch, tmp_path, capsys):
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    key = bt.Keypair.create_from_mnemonic(bt.Keypair.generate_mnemonic())
    seen: list[object] = []

    def subtensor(**kwargs):  # type: ignore[no-untyped-def]
        seen.append(kwargs)
        return SimpleNamespace(
            chain_endpoint=_C36_ENDPOINTS["local"], is_hotkey_registered=lambda **_k: False
        )

    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(deploy.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(
        bt, "Wallet", lambda **_kw: SimpleNamespace(name="w", hotkey=key, hotkey_str="h")
    )
    monkeypatch.setattr(bt, "Subtensor", subtensor)
    monkeypatch.setattr(deploy.sys, "argv", _c36_miner_argv(tmp_path, "--network", "local"))
    with pytest.raises(SystemExit):
        deploy.main()
    assert seen == [{"network": "local"}]
    prompt_lines = [line for line in capsys.readouterr().out.splitlines() if "refusing to" in line]
    assert len(prompt_lines) == 1
    assert "register hotkey" in prompt_lines[0]
    assert "network 'local'" in prompt_lines[0]


@pytest.mark.parametrize(
    ("network", "endpoint", "accepted"),
    [
        ("test", "wss://test.finney.opentensor.ai:443", True),
        ("test", _C36_MAINNET, False),
        ("test", "ws://127.0.0.1:9944", False),
        ("local", "ws://127.0.0.1:9944", True),
        ("local", "ws://localhost:9955", True),
        ("local", "ws://[::1]:9944", True),
        ("local", _C36_MAINNET, False),
        ("local", "ws://127.0.0.1.evil.example:9944", False),
        ("local", "", False),
        ("local", None, False),
    ],
)
def test_c36_verify_chain_endpoint_matches_selected_network(network, endpoint, accepted):
    deploy = _load_deploy()
    subtensor = SimpleNamespace(chain_endpoint=endpoint)
    if accepted:
        deploy._verify_chain_endpoint(subtensor, network)
    else:
        with pytest.raises(SystemExit) as excinfo:
            deploy._verify_chain_endpoint(subtensor, network)
        assert excinfo.value.code == 1


def test_c36_verify_chain_endpoint_fails_closed_without_endpoint_attribute():
    with pytest.raises(SystemExit):
        _load_deploy()._verify_chain_endpoint(SimpleNamespace(), "test")


def test_c36_register_main_refuses_local_redirected_to_mainnet(monkeypatch, capsys):
    """BT_SUBTENSOR_CHAIN_ENDPOINT can point the SDK's "local" at mainnet."""
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(bt, "Wallet", lambda **_kw: _c36_wallet())
    monkeypatch.setattr(
        bt,
        "Subtensor",
        lambda **_kw: SimpleNamespace(
            chain_endpoint=_C36_MAINNET,
            register_subnet=lambda **_k: pytest.fail("must not sign on a redirected endpoint"),
        ),
    )
    monkeypatch.setattr(
        deploy.sys,
        "argv",
        [
            "testnet_deploy.py",
            "register",
            "--wallet-name",
            "w",
            "--wallet-hotkey",
            "h",
            "--yes",
            "--network",
            "local",
        ],
    )
    with pytest.raises(SystemExit) as excinfo:
        deploy.main()
    assert excinfo.value.code == 1
    out = capsys.readouterr().out
    assert "not a loopback address" in out
    assert "BT_SUBTENSOR_CHAIN_ENDPOINT" in out


def test_c36_real_sdk_local_follows_env_override(monkeypatch):
    """Pin the SDK behaviour the endpoint check exists for."""
    pytest.importorskip("bittensor")
    import importlib

    settings = importlib.import_module("bittensor.core.settings")
    monkeypatch.setenv("BT_SUBTENSOR_CHAIN_ENDPOINT", _C36_MAINNET)
    try:
        assert importlib.reload(settings).NETWORK_MAP["local"] == _C36_MAINNET
    finally:
        monkeypatch.delenv("BT_SUBTENSOR_CHAIN_ENDPOINT")
        importlib.reload(settings)


def test_c36_validator_main_passes_network_and_checks_endpoint(monkeypatch, tmp_path, capsys):
    bt = pytest.importorskip("bittensor")
    deploy = _load_deploy()
    seen: list[object] = []

    def subtensor(**kwargs):  # type: ignore[no-untyped-def]
        seen.append(kwargs)
        return SimpleNamespace(
            chain_endpoint=_C36_MAINNET,
            is_hotkey_registered=lambda **_k: pytest.fail("must stop at the endpoint check"),
        )

    constitution = tmp_path / "constitution.yaml"
    constitution.write_text("name: t\nrules: []\n", encoding="utf-8")
    monkeypatch.setattr(deploy, "_check_bittensor", lambda: None)
    monkeypatch.setattr(
        deploy,
        "_load_authority_keys",
        lambda _p: SimpleNamespace(
            assigner_id="a", assigner_private_key=object(), request_signing_private_key=object()
        ),
    )
    monkeypatch.setattr(deploy, "_load_authorized_voter_keys", lambda _p: {})
    monkeypatch.setattr(deploy, "_build_validator_runtime", lambda *_a, **_k: (object(), object()))
    monkeypatch.setattr(bt, "Wallet", lambda **_kw: _c36_wallet())
    monkeypatch.setattr(bt, "Subtensor", subtensor)
    monkeypatch.setattr(
        deploy.sys,
        "argv",
        [
            "testnet_deploy.py",
            "validator",
            "--wallet-name",
            "w",
            "--wallet-hotkey",
            "h",
            "--constitution",
            str(constitution),
            "--authorized-voters",
            "unused.json",
            "--authority-keys",
            "unused.json",
            "--netuid",
            "1",
            "--network",
            "local",
        ],
    )
    with pytest.raises(SystemExit) as excinfo:
        deploy.main()
    assert excinfo.value.code == 1
    assert seen == [{"network": "local"}]
    assert "not a loopback address" in capsys.readouterr().out
