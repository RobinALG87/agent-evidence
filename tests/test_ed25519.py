"""Ed25519 signatures: CI signs with a private key, anyone with the public key can verify."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import hmac
import json
import shutil
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

import agent_evidence.signing as signing  # noqa: E402
from agent_evidence import (  # noqa: E402
    Ed25519PrivateKey,
    SigningUnavailableError,
    audit_trace,
    canonical_json,
    commit_inputs,
    compile_attestation,
    load_private_key,
    release_decision,
    verify_attestation,
    verify_manifest,
    verify_release_attestation,
)
from agent_evidence.cli import EXIT_FAIL, EXIT_OK, EXIT_REVIEW, main  # noqa: E402
from agent_evidence.intoto import dsse_pae, sign_dsse_envelope, to_intoto_statement, verify_dsse_envelope  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture()
def ws(tmp_path: Path) -> dict[str, str]:
    for name in ("healthy.jsonl", "policy.json"):
        shutil.copy(FIXTURES / name, tmp_path / name)
    claims = tmp_path / "claims.json"
    claims.write_text(json.dumps({"claims": [{"id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
                                              "tool_name": "search", "statement": "Search ran."}]}), encoding="utf-8")
    return {"trace": str(tmp_path / "healthy.jsonl"), "policy": str(tmp_path / "policy.json"),
            "claims": str(claims), "root": str(tmp_path)}


def _signed_gate(ws: dict[str, str], key: object, **kwargs: object) -> dict:
    pinned = commit_inputs({"trace": ws["trace"], "baseline": ws["trace"], "policy": ws["policy"]})
    return release_decision(ws["trace"], ws["trace"], ws["policy"], ws["claims"], allowed_roots=[ws["root"]],
                            signing_key=key, commitment=pinned, **kwargs)  # type: ignore[arg-type]


def _verify(ws: dict[str, str], obj: object, key: object) -> dict:
    path = Path(ws["root"]) / "artifact.json"
    path.write_text(json.dumps(obj), encoding="utf-8")
    return verify_release_attestation(str(path), allowed_roots=[ws["root"]], signing_key=key)  # type: ignore[arg-type]


# --- attestations and bundles ---------------------------------------------------------------


def test_public_key_verifies_and_releases(ws: dict[str, str]) -> None:
    private = Ed25519PrivateKey.generate()
    gate_out = _signed_gate(ws, private, key_id=private.public_key().fingerprint())
    sig = gate_out["attestation"]["signature"]
    assert sig["algorithm"] == "ed25519" and len(sig["value"]) == 128
    assert sig["key_id"].startswith("ed25519:")

    result = _verify(ws, gate_out, private.public_key())
    assert (result["status"], result["signature"], result["release_allowed"]) == ("PASS", "verified", True)
    assert verify_attestation(gate_out["attestation"], signing_key=private.public_key()) is True


def test_other_public_key_or_tampering_fails(ws: dict[str, str]) -> None:
    private = Ed25519PrivateKey.generate()
    gate_out = _signed_gate(ws, private)
    other = Ed25519PrivateKey.generate().public_key()
    assert _verify(ws, gate_out, other)["signature"] == "invalid"

    flipped = copy.deepcopy(gate_out)
    value = flipped["attestation"]["signature"]["value"]
    flipped["attestation"]["signature"]["value"] = ("0" if value[0] != "0" else "1") + value[1:]
    assert verify_attestation(flipped["attestation"], signing_key=private.public_key()) is False
    short = copy.deepcopy(gate_out["attestation"])
    short["signature"]["value"] = value[:64]
    assert verify_attestation(short, signing_key=private.public_key()) is False


def test_signatures_are_deterministic(ws: dict[str, str]) -> None:
    private = Ed25519PrivateKey.generate()
    decision = {"status": "REVIEW", "reason_codes": []}
    assert compile_attestation(decision, signing_key=private) == compile_attestation(decision, signing_key=private)


def test_algorithm_confusion_is_rejected(ws: dict[str, str]) -> None:
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    att = copy.deepcopy(_signed_gate(ws, private)["attestation"])
    # Attacker edits the decision and "signs" it with HMAC, using the (public!) key PEM as secret.
    att["reason_codes"] = ["FORGED"]
    unsigned = {k: v for k, v in att.items() if k not in {"signature", "attestation_hash"}}
    att["attestation_hash"] = hashlib.sha256(canonical_json(unsigned).encode()).hexdigest()
    body = {k: v for k, v in att.items() if k != "signature"}
    att["signature"] = {"algorithm": "hmac-sha256",
                        "value": hmac.new(public.to_pem(), canonical_json(body).encode(), hashlib.sha256).hexdigest()}
    assert verify_attestation(att) is True  # the forgery is internally consistent ...
    assert verify_attestation(att, signing_key="x" * 8) is False  # ... and a real HMAC check still runs
    assert verify_attestation(att, signing_key=public) is False  # key type fixes Ed25519
    assert verify_attestation(att, signing_key=public.to_pem()) is False  # PEM refused as HMAC key
    assert verify_attestation(att, signing_key=public.to_pem().decode()) is False


def test_hmac_and_ed25519_do_not_cross_verify(ws: dict[str, str]) -> None:
    private = Ed25519PrivateKey.generate()
    hmac_signed = _signed_gate(ws, "shared-secret")["attestation"]
    ed_signed = _signed_gate(ws, private)["attestation"]
    assert verify_attestation(hmac_signed, signing_key=private.public_key()) is False
    assert verify_attestation(ed_signed, signing_key="shared-secret") is False


def test_keys_cannot_be_misused() -> None:
    public = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(ValueError, match="verify but not sign"):
        compile_attestation({"status": "REVIEW"}, signing_key=public)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="PEM"):
        compile_attestation({"status": "REVIEW"}, signing_key=public.to_pem())
    assert "PRIVATE" not in repr(Ed25519PrivateKey.generate())


def test_evidence_bundle_ed25519(ws: dict[str, str]) -> None:
    private = Ed25519PrivateKey.generate()
    bundle = audit_trace(ws["trace"], ws["trace"], ws["policy"], allowed_roots=[ws["root"]], signing_key=private)
    assert bundle["signature"]["algorithm"] == "ed25519"
    assert verify_manifest(bundle, signing_key=private.public_key()) is True
    assert verify_manifest(bundle, signing_key=Ed25519PrivateKey.generate().public_key()) is False
    assert verify_manifest(bundle, signing_key="shared-secret") is False


# --- in-toto / DSSE -------------------------------------------------------------------------


def test_dsse_ed25519_is_a_standard_signature_over_pae(ws: dict[str, str]) -> None:
    private = Ed25519PrivateKey.generate()
    statement = to_intoto_statement(_signed_gate(ws, private)["attestation"])
    envelope = sign_dsse_envelope(statement, signing_key=private, key_id="ci")
    ok, decoded = verify_dsse_envelope(envelope, signing_key=private.public_key())
    assert ok and decoded == json.loads(canonical_json(statement))
    assert verify_dsse_envelope(envelope, signing_key=Ed25519PrivateKey.generate().public_key())[0] is False
    assert verify_dsse_envelope(envelope, signing_key="secret")[0] is False

    # Interop: any Ed25519 implementation verifies the raw signature over the DSSE PAE.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as RawPublic

    raw = RawPublic.from_public_bytes(private.public_key().raw_bytes())
    payload = base64.b64decode(envelope["payload"])
    raw.verify(base64.b64decode(envelope["signatures"][0]["sig"]), dsse_pae(envelope["payloadType"], payload))


# --- CLI ------------------------------------------------------------------------------------


def test_cli_keygen_sign_and_verify_with_public_key(ws: dict[str, str], tmp_path: Path) -> None:
    key, pub = str(tmp_path / "ci.key"), str(tmp_path / "ci.pub")
    out = tmp_path / "keygen.json"
    assert main(["keygen", "--private-key", key, "--public-key", pub, "--output", str(out)]) == EXIT_OK
    fingerprint = json.loads(out.read_text(encoding="utf-8"))["fingerprint"]
    assert fingerprint == load_private_key(key).public_key().fingerprint()
    assert main(["keygen", "--private-key", key, "--public-key", pub]) == EXIT_REVIEW  # never overwrites

    commitment = str(tmp_path / "commitment.json")
    main(["commit", "--input", ws["trace"], "--baseline", ws["trace"], "--policy", ws["policy"],
          "--root", ws["root"], "--output", commitment])
    gate = str(tmp_path / "gate.json")
    assert main(["gate", "--input", ws["trace"], "--baseline", ws["trace"], "--policy", ws["policy"],
                 "--claims", ws["claims"], "--root", ws["root"], "--commitment", commitment,
                 "--signing-key-file", key, "--key-id", fingerprint, "--output", gate]) == EXIT_OK
    verify = ["verify-attestation", "--attestation", gate, "--root", ws["root"], "--output", "-"]
    assert main([*verify, "--verify-key-file", pub]) == EXIT_OK
    assert main(verify) == EXIT_REVIEW  # signature present but not checked
    assert main([*verify, "--signing-key", Path(pub).read_text(encoding="utf-8")]) == EXIT_FAIL
    with pytest.raises(SystemExit):
        main([*verify, "--verify-key-file", pub, "--signing-key", "x"])

    bundle = str(tmp_path / "bundle.json")
    main(["audit", "--input", ws["trace"], "--baseline", ws["trace"], "--policy", ws["policy"],
          "--signing-key-file", key, "--output", bundle])
    assert main(["verify", "--bundle", bundle, "--verify-key-file", pub, "--output", "-"]) == EXIT_OK


def test_without_cryptography_ed25519_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    key, pub = str(tmp_path / "ci.key"), str(tmp_path / "ci.pub")
    signing.write_keypair(key, pub)

    def missing() -> object:
        raise SigningUnavailableError("Ed25519 needs the optional dependency")

    monkeypatch.setattr(signing, "_ed25519", missing)
    monkeypatch.setattr(signing, "_serialization", missing)
    assert signing.ed25519_available() is False
    with pytest.raises(SigningUnavailableError):
        load_private_key(key)
    assert main(["keygen", "--private-key", str(tmp_path / "k2"), "--public-key", str(tmp_path / "p2")]) == EXIT_REVIEW


# --- MCP ------------------------------------------------------------------------------------


def test_mcp_signs_with_key_file_and_verifies_with_public_key_only(
    ws: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_evidence import mcp_server

    key, pub = str(tmp_path / "mcp.key"), str(tmp_path / "mcp.pub")
    signing.write_keypair(key, pub)
    monkeypatch.setenv("AGENT_EVIDENCE_ROOT", ws["root"])
    monkeypatch.delenv("AGENT_EVIDENCE_SIGNING_KEY", raising=False)
    monkeypatch.setenv("AGENT_EVIDENCE_SIGNING_KEY_FILE", key)
    result = asyncio.run(mcp_server.release_decision_mcp(ws["trace"], ws["trace"], ws["policy"], ws["claims"]))
    assert result["attestation"]["signature"]["algorithm"] == "ed25519"
    path = Path(ws["root"]) / "mcp.json"
    path.write_text(json.dumps(result), encoding="utf-8")

    # A verify-only server holds just the public key.
    monkeypatch.delenv("AGENT_EVIDENCE_SIGNING_KEY_FILE")
    monkeypatch.setenv("AGENT_EVIDENCE_VERIFY_KEY_FILE", pub)
    checked = asyncio.run(mcp_server.verify_release_attestation_mcp(str(path)))
    assert (checked["status"], checked["signature"]) == ("PASS", "verified")
    assert checked["release_allowed"] is False  # MCP-issued: inputs still need re-hashing

    monkeypatch.setenv("AGENT_EVIDENCE_SIGNING_KEY", "also-hmac")
    with pytest.raises(ValueError, match="not both"):
        asyncio.run(mcp_server.verify_release_attestation_mcp(str(path)))
