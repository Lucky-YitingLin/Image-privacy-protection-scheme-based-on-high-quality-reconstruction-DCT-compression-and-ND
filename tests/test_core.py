"""Regression tests for the documented direct-encryption reconstruction profile."""

from __future__ import annotations

import json

import numpy as np
from PIL import Image
import pytest

from papercrypt import (
    CipherMetadata,
    IntegrityError,
    KeyMaterial,
    MetadataError,
    ReproductionProfile,
    decrypt_array,
    decrypt_file,
    encrypt_array,
    encrypt_file,
    filter_diffuse_channel,
    filter_undiffuse_channel,
    rubik_permute_channel,
    rubik_unpermute_channel,
)


# Fixed material makes test failures reproducible without exposing a real user key.
KEY = KeyMaterial(
    0.73123456789012,
    0.21765432109876,
    0.39876543210987,
    0.61345678901234,
    0.18765432101234,
    0.28765432101234,
)


def test_filter_roundtrip() -> None:
    """The causal filtering recurrence must be exactly invertible modulo 256."""
    rng = np.random.default_rng(1)
    source = rng.integers(0, 256, size=(17, 19), dtype=np.uint8)
    kernel = np.asarray([[123456789, 987654321], [1122334455, 1]], dtype=object)

    cipher = filter_diffuse_channel(source, kernel)
    restored = filter_undiffuse_channel(cipher, kernel)

    assert np.array_equal(source, restored)


def test_rubik_roundtrip_for_non_square_channel() -> None:
    """Row/column vectorization must preserve the inverse on non-square arrays."""
    rng = np.random.default_rng(2)
    source = rng.integers(0, 256, size=(18, 23), dtype=np.uint8)
    first_sequence = rng.integers(0, 256, size=18, dtype=np.uint8)
    second_sequence = rng.integers(0, 256, size=23, dtype=np.uint8)

    cipher = rubik_permute_channel(source, first_sequence, second_sequence, iterations=3)
    restored = rubik_unpermute_channel(cipher, first_sequence, second_sequence, iterations=3)

    assert np.array_equal(source, restored)


@pytest.mark.parametrize("shape", [(1, 1, 3), (1, 9, 3), (9, 1, 3), (31, 29, 3)])
def test_full_rgb_roundtrip_for_edge_dimensions(shape: tuple[int, int, int]) -> None:
    """All positive RGB dimensions, including one-pixel edges, round-trip exactly."""
    rng = np.random.default_rng(sum(shape))
    source = rng.integers(0, 256, size=shape, dtype=np.uint8)
    profile = ReproductionProfile(iterations=2)

    cipher, metadata = encrypt_array(source, KEY, profile)
    restored = decrypt_array(cipher, KEY, metadata)

    assert np.array_equal(source, restored)
    if source.size > 3:
        assert not np.array_equal(source, cipher)


def test_wrong_key_is_detected_by_default_digest_verification() -> None:
    """A wrong key must not silently return bytes that look like a valid recovery."""
    rng = np.random.default_rng(4)
    source = rng.integers(0, 256, size=(16, 16, 3), dtype=np.uint8)
    cipher, metadata = encrypt_array(source, KEY)
    wrong_key = KeyMaterial(KEY.key1 + 1e-8, KEY.key2, KEY.key3, KEY.key4, KEY.key5, KEY.key6)

    with pytest.raises(IntegrityError, match="Recovered pixels"):
        decrypt_array(cipher, wrong_key, metadata)


def test_digest_verification_can_be_disabled_for_diagnostics() -> None:
    """The opt-out remains available for experiments that inspect failed output."""
    rng = np.random.default_rng(5)
    source = rng.integers(0, 256, size=(16, 16, 3), dtype=np.uint8)
    cipher, metadata = encrypt_array(source, KEY)
    wrong_key = KeyMaterial(KEY.key1 + 1e-8, KEY.key2, KEY.key3, KEY.key4, KEY.key5, KEY.key6)

    recovered = decrypt_array(cipher, wrong_key, metadata, verify_digest=False)

    assert not np.array_equal(source, recovered)


def test_metadata_roundtrip_and_invalid_digest_rejection() -> None:
    """Sidecars are stable JSON and reject malformed or unsupported content."""
    source = np.zeros((3, 4, 3), dtype=np.uint8)
    _, metadata = encrypt_array(source, KEY)

    restored_metadata = CipherMetadata.from_json(metadata.to_json())
    assert restored_metadata == metadata

    document = json.loads(metadata.to_json())
    document["plaintext_sha256"] = "not-a-digest"
    with pytest.raises(MetadataError, match="plaintext_sha256"):
        CipherMetadata.from_json(json.dumps(document))


def test_lossless_file_roundtrip_and_sidecar(tmp_path: pytest.TempPathFactory) -> None:
    """The file API persists a deterministic sidecar beside a lossless cipher."""
    rng = np.random.default_rng(6)
    source = rng.integers(0, 256, size=(13, 17, 3), dtype=np.uint8)
    input_path = tmp_path / "input.png"
    cipher_path = tmp_path / "cipher.png"
    recovered_path = tmp_path / "recovered.png"
    Image.fromarray(source, mode="RGB").save(input_path)

    metadata_path = encrypt_file(input_path, cipher_path, KEY)
    written_path = decrypt_file(cipher_path, recovered_path, KEY)

    with Image.open(recovered_path) as restored_image:
        restored = np.asarray(restored_image.convert("RGB"), dtype=np.uint8)
    assert metadata_path == cipher_path.with_suffix(".png.json")
    assert written_path == recovered_path
    assert metadata_path.is_file()
    assert np.array_equal(source, restored)


def test_lossy_ciphertext_extension_is_rejected(tmp_path: pytest.TempPathFactory) -> None:
    """Reject JPEG output before it can destroy bytes needed by decryption."""
    source = np.zeros((2, 2, 3), dtype=np.uint8)
    input_path = tmp_path / "input.png"
    Image.fromarray(source, mode="RGB").save(input_path)

    with pytest.raises(ValueError, match="lossless"):
        encrypt_file(input_path, tmp_path / "cipher.jpg", KEY)
