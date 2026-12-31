"""Regression tests for ElGamal signature parameter binding and bounds checks."""

from __future__ import annotations

from crypto_engine.m3_hash_mac_sig import elgamal_generate_keypair, elgamal_sign, elgamal_verify


def test_elgamal_roundtrip_and_message_tamper() -> None:
    priv, pub = elgamal_generate_keypair()
    msg = b"ENCLAVE board approval"
    sig = elgamal_sign(msg, priv)

    assert elgamal_verify(msg, sig, pub)["valid"] is True
    assert elgamal_verify(b"ENCLAVE board tampered", sig, pub)["valid"] is False


def test_elgamal_rejects_untrusted_domain_parameter_forgery() -> None:
    _, pub = elgamal_generate_keypair()
    # Forgery that satisfies 1^h == y^4 * 4^2 (mod 5) if p and g are taken from signature.
    forged = {"p": "0x5", "g": "0x1", "r": "0x4", "s": "0x2"}
    result = elgamal_verify(b"forged transfer", forged, pub)
    assert result["valid"] is False
    assert "mismatch" in result["reason"]


def test_elgamal_rejects_mismatched_generator_and_invalid_pubkey() -> None:
    priv, pub = elgamal_generate_keypair()
    sig = elgamal_sign(b"authentic", priv)

    bad_g = {**sig, "g": hex(pub["g"] + 1)}
    assert elgamal_verify(b"authentic", bad_g, pub)["valid"] is False

    bad_pub = {**pub, "y": 1}
    assert elgamal_verify(b"authentic", sig, bad_pub)["valid"] is False

    bool_pub = {**pub, "y": True}
    assert elgamal_verify(b"authentic", sig, bool_pub)["valid"] is False


def test_elgamal_accepts_signature_without_redundant_domain_params() -> None:
    priv, pub = elgamal_generate_keypair()
    msg = b"minimal signature payload"
    sig = elgamal_sign(msg, priv)
    minimal = {"r": sig["r"], "s": sig["s"]}
    assert elgamal_verify(msg, minimal, pub)["valid"] is True


def test_elgamal_rejects_out_of_range_signature_components() -> None:
    priv, pub = elgamal_generate_keypair()
    sig = elgamal_sign(b"bounds", priv)
    assert elgamal_verify(b"bounds", {**sig, "r": "0x0"}, pub)["valid"] is False
    assert elgamal_verify(b"bounds", {**sig, "r": hex(pub["p"])}, pub)["valid"] is False
    assert elgamal_verify(b"bounds", {**sig, "s": "0x0"}, pub)["valid"] is False
    assert elgamal_verify(b"bounds", {**sig, "s": hex(pub["p"] - 1)}, pub)["valid"] is False
