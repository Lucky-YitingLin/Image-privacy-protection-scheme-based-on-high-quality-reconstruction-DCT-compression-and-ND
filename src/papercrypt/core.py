"""Core primitives for the encryption-stage reproduction of Lin et al. (2024).

The paper describes a joint compression-and-encryption scheme.  This module
implements only the direct RGB encryption path used for the paper's direct
encryption experiments: SHA-256-dependent 2D-LSCM sequences, Rubik-style
permutation, XOR masking, and reversible filtering diffusion.  It deliberately
does not claim bit-identical compatibility with the authors' unpublished
MATLAB implementation; see ``docs/REPRODUCTION_NOTES.md`` for every
paper-level ambiguity made explicit here.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import math
from numbers import Integral, Real
from pathlib import Path
import re
import secrets
from typing import Callable, Iterable

import numpy as np
from PIL import Image, UnidentifiedImageError


METADATA_VERSION = 1
"""Version of the JSON sidecar schema written by :func:`encrypt_file`."""

RGB_CHANNELS = 3
"""Number of channels accepted by the direct RGB implementation."""

LOSSLESS_IMAGE_SUFFIXES = frozenset({".bmp", ".png", ".tif", ".tiff"})
"""Output formats that preserve all RGB samples needed for exact decryption."""


class MetadataError(ValueError):
    """Raised when a ciphertext sidecar is absent, malformed, or unsupported."""


class IntegrityError(ValueError):
    """Raised when decrypted pixels do not match the sidecar plaintext digest.

    The stored digest catches wrong keys, corrupted files, and profile mismatch.
    It is *not* a message-authentication code, because the digest and sidecar are
    not secret or authenticated by this academic construction.
    """


@dataclass(frozen=True)
class KeyMaterial:
    """Six finite secret values used by the disturbed-key schedule in Eq. (12).

    ``r`` parameters are reduced modulo 1 and initial-state parameters are
    reduced modulo 0.5 by :func:`disturbed_parameters`.  Consequently, callers
    may provide any finite real values, although generating values in those
    nominal intervals makes key files easier to inspect.
    """

    key1: float
    key2: float
    key3: float
    key4: float
    key5: float
    key6: float

    def __post_init__(self) -> None:
        """Normalize real-number inputs and reject non-finite key material."""
        for field_name in ("key1", "key2", "key3", "key4", "key5", "key6"):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, Real):
                raise TypeError(f"{field_name} must be a finite real number.")
            normalized = float(value)
            if not math.isfinite(normalized):
                raise ValueError(f"{field_name} must be finite.")
            object.__setattr__(self, field_name, normalized)

    def as_tuple(self) -> tuple[float, float, float, float, float, float]:
        """Return the serializable six-value key representation in Eq. (12) order."""
        return (self.key1, self.key2, self.key3, self.key4, self.key5, self.key6)

    @classmethod
    def from_iterable(cls, values: Iterable[float]) -> "KeyMaterial":
        """Build a key from exactly six values, with a clear length error."""
        parsed = tuple(float(value) for value in values)
        if len(parsed) != 6:
            raise ValueError("Exactly six key values are required.")
        return cls(*parsed)


def generate_key() -> KeyMaterial:
    """Create a six-component key using ``secrets`` rather than a PRNG seed.

    The six values are sampled directly from the intervals implied by Eq. (12):
    ``r`` values lie in ``[0, 1)`` and state values lie in ``[0, 0.5)``.  Python's
    53-bit float mantissa is used so serialization round-trips exactly enough for
    this implementation.
    """

    def unit_interval() -> float:
        """Draw one reproducible-serialization float from the half-open unit interval."""
        return secrets.randbits(53) / float(1 << 53)

    return KeyMaterial(
        unit_interval(),
        unit_interval() * 0.5,
        unit_interval() * 0.5,
        unit_interval(),
        unit_interval() * 0.5,
        unit_interval() * 0.5,
    )


@dataclass(frozen=True)
class ReproductionProfile:
    """Deterministic choices for details the article leaves unspecified.

    The article does not define a scalarization of the 2D map, a real-to-byte
    conversion, packing of the 96 filter-key bits, a numeric ``Iteration_max``,
    or an unambiguous reversible boundary rule for the 2x2 filter.  Persisting
    this profile in ciphertext metadata makes a result reproducible even if a
    future profile is added.
    """

    iterations: int = 1
    chaos_scale: int = 10**14
    modulus: int = 256
    scalar_component: str = "x"
    boundary_mode: str = "zero"

    def validate(self) -> None:
        """Check that this implementation can reproduce the requested profile."""
        if isinstance(self.iterations, bool) or not isinstance(self.iterations, int) or self.iterations < 1:
            raise ValueError("iterations must be an integer >= 1.")
        if (
            isinstance(self.chaos_scale, bool)
            or not isinstance(self.chaos_scale, int)
            or not 0 < self.chaos_scale <= 10**15
        ):
            raise ValueError("chaos_scale must be an integer in the range 1..10^15.")
        if self.modulus != 256:
            raise ValueError("This reproduction targets 8-bit RGB images (modulus=256).")
        if self.scalar_component not in {"x", "y"}:
            raise ValueError("scalar_component must be either 'x' or 'y'.")
        if self.boundary_mode != "zero":
            raise ValueError("Only the deterministic reversible zero boundary is implemented.")


@dataclass(frozen=True)
class CipherMetadata:
    """The non-secret information required to regenerate a cipher's sequences.

    Plaintext-dependent chaotic parameters make the plaintext SHA-256 digest
    necessary at decrypt time.  The sidecar intentionally records that digest,
    shape, and profile, but never the six key components.
    """

    version: int
    plaintext_sha256: str
    shape: tuple[int, int, int]
    profile: dict[str, object]

    def validate(self) -> None:
        """Validate schema fields before encryption, serialization, or decryption."""
        if self.version != METADATA_VERSION:
            raise MetadataError(
                f"Unsupported metadata version {self.version}; expected {METADATA_VERSION}."
            )
        if not isinstance(self.plaintext_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", self.plaintext_sha256
        ):
            raise MetadataError("plaintext_sha256 must be a lowercase SHA-256 hex digest.")
        if len(self.shape) != 3 or any(
            isinstance(value, bool) or not isinstance(value, Integral) or int(value) < 1
            for value in self.shape
        ):
            raise MetadataError("shape must be a three-element tuple of positive integers.")
        if int(self.shape[2]) != RGB_CHANNELS:
            raise MetadataError("Only RGB metadata with exactly three channels is supported.")
        if not isinstance(self.profile, dict):
            raise MetadataError("profile must be a JSON object.")
        try:
            ReproductionProfile(**self.profile).validate()
        except (TypeError, ValueError) as exc:
            raise MetadataError(f"Unsupported reproduction profile: {exc}") from exc

    def to_json(self) -> str:
        """Serialize validated metadata as stable, human-readable UTF-8 JSON."""
        self.validate()
        return json.dumps(
            {
                "version": self.version,
                "plaintext_sha256": self.plaintext_sha256,
                "shape": list(self.shape),
                "profile": self.profile,
            },
            indent=2,
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> "CipherMetadata":
        """Parse and validate a sidecar, converting JSON lists to tuple shape."""
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise MetadataError(f"Metadata is not valid JSON: {exc.msg}.") from exc
        if not isinstance(raw, dict):
            raise MetadataError("Metadata root must be a JSON object.")

        try:
            raw_version = raw["version"]
            if isinstance(raw_version, bool):
                raise TypeError("boolean version")
            raw_shape = raw["shape"]
            if isinstance(raw_shape, (str, bytes)):
                raise TypeError("string shape")
            metadata = cls(
                version=int(raw_version),
                plaintext_sha256=str(raw["plaintext_sha256"]).lower(),
                shape=tuple(int(value) for value in raw_shape),
                profile=dict(raw["profile"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise MetadataError(f"Metadata fields are invalid: {exc}.") from exc

        metadata.validate()
        return metadata


# ---------------------------------------------------------------------------
# Input normalization and SHA-256-dependent key schedule (paper Sec. 2.1).
# ---------------------------------------------------------------------------

def _as_rgb_u8(image: np.ndarray) -> np.ndarray:
    """Return a contiguous ``(height, width, 3)`` uint8 array or explain why not."""
    array = np.asarray(image)
    if array.dtype != np.uint8:
        raise TypeError("Image must use dtype=uint8.")
    if array.ndim != 3 or array.shape[2] != RGB_CHANNELS:
        raise ValueError("Image must have shape (height, width, 3) in RGB order.")
    if array.shape[0] < 1 or array.shape[1] < 1:
        raise ValueError("Image height and width must both be positive.")
    return np.ascontiguousarray(array)


def _as_channel_u8(channel: np.ndarray) -> np.ndarray:
    """Validate a single RGB channel used by the public permutation functions."""
    array = np.asarray(channel)
    if array.dtype != np.uint8:
        raise TypeError("Channel data must use dtype=uint8.")
    if array.ndim != 2 or array.shape[0] < 1 or array.shape[1] < 1:
        raise ValueError("Channel data must have a positive two-dimensional shape.")
    return np.ascontiguousarray(array)


def _as_u8_sequence(values: np.ndarray, expected_length: int, name: str) -> np.ndarray:
    """Validate a chaotic byte sequence without silently wrapping bad inputs."""
    sequence = np.asarray(values)
    if sequence.ndim != 1 or sequence.size != expected_length:
        raise ValueError(f"{name} must be a one-dimensional sequence of length {expected_length}.")
    if not np.issubdtype(sequence.dtype, np.integer) or np.issubdtype(sequence.dtype, np.bool_):
        raise TypeError(f"{name} must contain integer byte values.")
    if np.any(sequence < 0) or np.any(sequence > 255):
        raise ValueError(f"{name} values must lie in the interval 0..255.")
    return np.ascontiguousarray(sequence.astype(np.uint8, copy=False))


def canonical_image_bytes(image: np.ndarray) -> bytes:
    """Return canonical RGB pixel bytes used for the plaintext SHA-256 digest.

    The paper says to hash the plaintext image but does not identify a file-level
    serialization.  Hashing C-order RGB samples prevents PNG/JPEG metadata or
    container choices from changing the chaotic sequence.
    """
    return _as_rgb_u8(image).tobytes(order="C")


def plaintext_sha256(image: np.ndarray) -> str:
    """Calculate the lowercase SHA-256 digest of canonical RGB pixel bytes."""
    return hashlib.sha256(canonical_image_bytes(image)).hexdigest()


def _hash_bytes_from_hex(hash_hex: str) -> np.ndarray:
    """Decode the 32 digest bytes required by the six overlapping XOR windows."""
    if not isinstance(hash_hex, str) or not re.fullmatch(r"[0-9A-Fa-f]{64}", hash_hex):
        raise ValueError("SHA-256 digest must be exactly 64 hexadecimal characters.")
    return np.frombuffer(bytes.fromhex(hash_hex), dtype=np.uint8).astype(np.int64)


def hash_interference(hash_hex: str) -> np.ndarray:
    """Compute the six normalized overlapping XOR values in Eq. (10).

    Each window contains twelve digest bytes.  Their starting positions are
    ``1, 5, 9, 13, 17, 21`` in the paper's one-based notation, and all six values
    share the sum of the 32 digest bytes as their denominator.
    """
    values = _hash_bytes_from_hex(hash_hex)
    denominator = int(values.sum())
    if denominator == 0:
        # A SHA-256 digest of all zero bytes is astronomically unlikely, but the
        # printed formula would divide by zero, so fail explicitly.
        raise ValueError("Degenerate SHA-256 digest: byte sum is zero.")

    interference = np.empty(6, dtype=np.float64)
    for index, start in enumerate((0, 4, 8, 12, 16, 20)):
        xor_value = 0
        for value in values[start : start + 12]:
            xor_value ^= int(value)
        interference[index] = xor_value / denominator
    return interference


def disturbed_parameters(
    hash_hex: str,
    key: KeyMaterial,
) -> tuple[float, float, float, float, float, float]:
    """Apply Eqs. (11)-(12) to derive the two 2D-LSCM parameter triples."""
    if not isinstance(key, KeyMaterial):
        raise TypeError("key must be a KeyMaterial instance.")

    interference = hash_interference(hash_hex)
    key_interference = float(interference.sum())
    if key_interference == 0.0:
        # The paper gives no convention for this theoretical edge case.
        raise ValueError("Degenerate interference vector: G(Key) is zero.")

    key_values = key.as_tuple()
    return (
        (key_values[0] + interference[0] / key_interference) % 1.0,
        (key_values[1] + interference[1] / key_interference) % 0.5,
        (key_values[2] + interference[2] / key_interference) % 0.5,
        (key_values[3] + interference[3] / key_interference) % 1.0,
        (key_values[4] + interference[4] / key_interference) % 0.5,
        (key_values[5] + interference[5] / key_interference) % 0.5,
    )


# ---------------------------------------------------------------------------
# 2D-LSCM sequence generation (paper Eq. (1) and Eq. (13)).
# ---------------------------------------------------------------------------

def lscm_2d(
    r: float,
    x0: float,
    y0: float,
    length: int,
    *,
    component: str = "x",
) -> np.ndarray:
    """Iterate Eq. (1) and return the requested scalar component.

    The article defines a two-dimensional state ``(x_i, y_i)`` but later names a
    single sequence ``2D-LSCM(..., L)``.  ``component`` documents the explicit
    reconstruction choice; the update of ``y_i`` correctly uses the new ``x_i``.
    """
    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError("length must be a non-negative integer.")
    if component not in {"x", "y"}:
        raise ValueError("component must be either 'x' or 'y'.")
    for name, value in (("r", r), ("x0", x0), ("y0", y0)):
        if isinstance(value, bool) or not isinstance(value, Real) or not math.isfinite(float(value)):
            raise ValueError(f"{name} must be a finite real number.")

    output = np.empty(length, dtype=np.float64)
    x, y = float(x0), float(y0)
    for index in range(length):
        x_next = math.sin(
            math.pi * (4.0 * float(r) * x * (1.0 - x) + (1.0 - float(r)) * math.sin(math.pi * y))
        )
        y_next = math.sin(
            math.pi * (4.0 * float(r) * y * (1.0 - y) + (1.0 - float(r)) * math.sin(math.pi * x_next))
        )
        x, y = x_next, y_next
        output[index] = x if component == "x" else y
    return output


def _chaos_to_uint(sequence: np.ndarray, scale: int, modulus: int) -> np.ndarray:
    """Map finite real samples to integer residues using the documented profile."""
    samples = np.asarray(sequence, dtype=np.float64)
    if samples.ndim != 1 or not np.all(np.isfinite(samples)):
        raise ValueError("Chaotic samples must be a finite one-dimensional sequence.")
    mapped = np.floor(np.abs(samples) * float(scale))
    if np.any(mapped > np.iinfo(np.uint64).max):
        raise ValueError("chaos_scale produces values outside the supported integer range.")
    return (mapped.astype(np.uint64) % np.uint64(modulus)).astype(np.uint8)


def _chaos_to_u8(sequence: np.ndarray, scale: int) -> np.ndarray:
    """Map sequence samples to the alpha=8-bit values requested in Sec. 2.7."""
    return _chaos_to_uint(sequence, scale, 256)


def _chaos_to_3bits(sequence: np.ndarray, scale: int) -> np.ndarray:
    """Map each tail sample to one three-bit value for the 96-bit key policy."""
    return _chaos_to_uint(sequence, scale, 8)


def generate_sequences(
    height: int,
    width: int,
    hash_hex: str,
    key: KeyMaterial,
    profile: ReproductionProfile,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, tuple[float, ...]]:
    """Generate ``S1``, ``S2``, raw ``S3``, and disturbed parameters for an image.

    Eq. (13) asks for ``H+16`` and ``W+16`` map samples.  The first portions are
    reduced to bytes for the permutation; the final 16 samples from each run are
    retained as raw reals because they form the filter-key source ``S3``.
    """
    if isinstance(height, bool) or not isinstance(height, int) or height < 1:
        raise ValueError("height must be a positive integer.")
    if isinstance(width, bool) or not isinstance(width, int) or width < 1:
        raise ValueError("width must be a positive integer.")
    if not isinstance(profile, ReproductionProfile):
        raise TypeError("profile must be a ReproductionProfile instance.")
    profile.validate()

    disturbed = disturbed_parameters(hash_hex, key)
    r1, x01, y01, r2, x02, y02 = disturbed
    raw_first = lscm_2d(r1, x01, y01, height + 16, component=profile.scalar_component)
    raw_second = lscm_2d(r2, x02, y02, width + 16, component=profile.scalar_component)
    first_sequence = _chaos_to_u8(raw_first[:height], profile.chaos_scale)
    second_sequence = _chaos_to_u8(raw_second[:width], profile.chaos_scale)
    third_sequence = np.concatenate([raw_first[height:], raw_second[width:]])
    return first_sequence, second_sequence, third_sequence, disturbed


# ---------------------------------------------------------------------------
# Rubik-style permutation (paper Sec. 2.7, Eqs. (39)-(47)).
# ---------------------------------------------------------------------------

def _validate_iterations(iterations: int) -> None:
    """Keep standalone permutation calls consistent with ``ReproductionProfile``."""
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise ValueError("iterations must be an integer >= 1.")


def _row_shift(channel: np.ndarray, sequence: np.ndarray, *, inverse: bool) -> np.ndarray:
    """Apply or undo all parity-controlled circular row shifts without Python loops."""
    height, width = channel.shape
    parity = np.sum(channel, axis=1, dtype=np.uint64) % 2
    signed_shift = np.where(parity == 1, sequence.astype(np.int64), -sequence.astype(np.int64))
    if inverse:
        signed_shift = -signed_shift

    # ``np.roll(row, shift)`` takes output column j from input j-shift.  The
    # broadcast index matrix applies the paper's individual shift to every row.
    source_columns = (np.arange(width)[None, :] - signed_shift[:, None]) % width
    return channel[np.arange(height)[:, None], source_columns]


def _column_shift(channel: np.ndarray, sequence: np.ndarray, *, inverse: bool) -> np.ndarray:
    """Apply or undo all parity-controlled circular column shifts without loops."""
    height, width = channel.shape
    parity = np.sum(channel, axis=0, dtype=np.uint64) % 2
    signed_shift = np.where(parity == 1, sequence.astype(np.int64), -sequence.astype(np.int64))
    if inverse:
        signed_shift = -signed_shift

    # This is the column-oriented analogue of ``_row_shift``: each output row
    # pulls from its source row, while its column remains unchanged.
    source_rows = (np.arange(height)[:, None] - signed_shift[None, :]) % height
    return channel[source_rows, np.arange(width)[None, :]]


def _xor_rows(channel: np.ndarray, second_sequence: np.ndarray) -> np.ndarray:
    """Apply Eqs. (44)-(45): normal S2 on odd paper rows, reversed S2 on even."""
    normal = second_sequence[None, :]
    reversed_sequence = second_sequence[::-1][None, :]
    row_is_odd_in_paper = (np.arange(channel.shape[0])[:, None] % 2) == 0
    mask = np.where(row_is_odd_in_paper, normal, reversed_sequence)
    return np.bitwise_xor(channel, mask)


def _xor_columns(channel: np.ndarray, first_sequence: np.ndarray) -> np.ndarray:
    """Apply Eqs. (46)-(47): normal S1 on odd paper columns, reversed S1 on even."""
    normal = first_sequence[:, None]
    reversed_sequence = first_sequence[::-1][:, None]
    column_is_odd_in_paper = (np.arange(channel.shape[1])[None, :] % 2) == 0
    mask = np.where(column_is_odd_in_paper, normal, reversed_sequence)
    return np.bitwise_xor(channel, mask)


def rubik_permute_channel(
    channel: np.ndarray,
    s1: np.ndarray,
    s2: np.ndarray,
    iterations: int = 1,
) -> np.ndarray:
    """Run one channel through the row/column shift and XOR stages in Sec. 2.7.

    The direction convention is explicit: parity 0 means left/up and parity 1
    means right/down.  The paper describes this choice but does not print an
    unambiguous direction table, so it is part of this reproduction profile.
    """
    output = _as_channel_u8(channel)
    first_sequence = _as_u8_sequence(s1, output.shape[0], "s1")
    second_sequence = _as_u8_sequence(s2, output.shape[1], "s2")
    _validate_iterations(iterations)

    for _ in range(iterations):
        output = _row_shift(output, first_sequence, inverse=False)
        output = _column_shift(output, second_sequence, inverse=False)
        output = _xor_rows(output, second_sequence)
        output = _xor_columns(output, first_sequence)
    return np.ascontiguousarray(output)


def rubik_unpermute_channel(
    channel: np.ndarray,
    s1: np.ndarray,
    s2: np.ndarray,
    iterations: int = 1,
) -> np.ndarray:
    """Undo :func:`rubik_permute_channel` in the required reverse-stage order."""
    output = _as_channel_u8(channel)
    first_sequence = _as_u8_sequence(s1, output.shape[0], "s1")
    second_sequence = _as_u8_sequence(s2, output.shape[1], "s2")
    _validate_iterations(iterations)

    for _ in range(iterations):
        # XOR is self-inverse, but stages still have to be visited in reverse.
        output = _xor_columns(output, first_sequence)
        output = _xor_rows(output, second_sequence)
        output = _column_shift(output, second_sequence, inverse=True)
        output = _row_shift(output, first_sequence, inverse=True)
    return np.ascontiguousarray(output)


# ---------------------------------------------------------------------------
# Reversible filtering diffusion (paper Sec. 2.8, Eqs. (48)-(53)).
# ---------------------------------------------------------------------------

def filter_kernel_from_s3(s3_raw: np.ndarray, scale: int) -> np.ndarray:
    """Build the Eq. (48) filter from the 32 raw tail samples in ``S3``.

    Section 2.8 refers to 96 bits even though Eq. (13) gives 32 real tail
    samples.  This implementation deterministically maps each sample to a
    three-bit residue, concatenates the 32 groups, and splits the result into
    three 32-bit integers.  ``argsort + 1`` preserves the paper's MATLAB-style
    one-based index vector used to perturb those integers.
    """
    if isinstance(scale, bool) or not isinstance(scale, int) or not 0 < scale <= 10**15:
        raise ValueError("scale must be an integer in the range 1..10^15.")
    samples = np.asarray(s3_raw, dtype=np.float64)
    if samples.ndim != 1 or samples.size != 32:
        raise ValueError("S3 must contain exactly 32 raw chaotic samples.")

    three_bit_values = _chaos_to_3bits(samples, scale)
    bits = "".join(f"{int(value):03b}" for value in three_bit_values)
    words = np.asarray([int(bits[offset : offset + 32], 2) for offset in (0, 32, 64)], dtype=np.uint64)
    index_vector = np.argsort(words, kind="stable").astype(np.uint64) + 1
    perturbed = words + index_vector
    return np.asarray(
        [[perturbed[0], perturbed[1]], [perturbed[2], np.uint64(1)]],
        dtype=np.uint64,
    )


def _filter_coefficients(kernel: np.ndarray, modulus: int) -> tuple[int, int, int]:
    """Validate the 2x2 filter and return its three causal coefficients modulo F."""
    raw_kernel = np.asarray(kernel, dtype=object)
    if raw_kernel.shape != (2, 2):
        raise ValueError("kernel must have shape (2, 2).")

    values: list[int] = []
    for value in raw_kernel.flat:
        if isinstance(value, (bool, np.bool_)) or not isinstance(value, Integral):
            raise TypeError("kernel values must be integers.")
        values.append(int(value))
    if values[3] % modulus != 1:
        raise ValueError("kernel[1, 1] must equal 1 modulo the image modulus.")
    return values[0] % modulus, values[1] % modulus, values[2] % modulus


def filter_diffuse_channel(
    channel: np.ndarray,
    kernel: np.ndarray,
    modulus: int = 256,
) -> np.ndarray:
    """Encrypt one channel with the causal 2x2 recurrence in Eqs. (49)-(50).

    The paper describes an "opposite-direction" boundary extension but does not
    specify a reversible index rule.  This profile uses a fixed zero boundary:
    unavailable top, left, and top-left processed pixels contribute zero.  The
    interior recurrence follows Eq. (50), with ``y`` represented by the paper's
    one-based column coordinate ``column + 1``.
    """
    if modulus != 256:
        raise ValueError("This reproduction targets 8-bit RGB images (modulus=256).")
    source = _as_channel_u8(channel)
    k00, k01, k10 = _filter_coefficients(kernel, modulus)
    height, width = source.shape
    cipher = np.empty_like(source)

    for row in range(height):
        for column in range(width):
            accumulator = int(source[row, column]) + column + 1
            if row > 0 and column > 0:
                accumulator += k00 * int(cipher[row - 1, column - 1])
            if row > 0:
                accumulator += k01 * int(cipher[row - 1, column])
            if column > 0:
                accumulator += k10 * int(cipher[row, column - 1])
            cipher[row, column] = accumulator % modulus
    return cipher


def filter_undiffuse_channel(
    channel: np.ndarray,
    kernel: np.ndarray,
    modulus: int = 256,
) -> np.ndarray:
    """Undo :func:`filter_diffuse_channel` using the exact Eq. (53) recurrence."""
    if modulus != 256:
        raise ValueError("This reproduction targets 8-bit RGB images (modulus=256).")
    cipher = _as_channel_u8(channel)
    k00, k01, k10 = _filter_coefficients(kernel, modulus)
    height, width = cipher.shape
    source = np.empty_like(cipher)

    for row in range(height):
        for column in range(width):
            accumulator = int(cipher[row, column]) - column - 1
            if row > 0 and column > 0:
                accumulator -= k00 * int(cipher[row - 1, column - 1])
            if row > 0:
                accumulator -= k01 * int(cipher[row - 1, column])
            if column > 0:
                accumulator -= k10 * int(cipher[row, column - 1])
            source[row, column] = accumulator % modulus
    return source


# ---------------------------------------------------------------------------
# Complete RGB and file-oriented APIs.
# ---------------------------------------------------------------------------

def _apply_channel_transform(
    image: np.ndarray,
    transform: Callable[[np.ndarray], np.ndarray],
) -> np.ndarray:
    """Apply a channel-preserving transform while keeping RGB allocation explicit."""
    result = np.empty_like(image)
    for channel_index in range(RGB_CHANNELS):
        result[:, :, channel_index] = transform(image[:, :, channel_index])
    return result


def encrypt_array(
    image: np.ndarray,
    key: KeyMaterial,
    profile: ReproductionProfile | None = None,
) -> tuple[np.ndarray, CipherMetadata]:
    """Encrypt an RGB uint8 image using the implemented stages of the paper.

    No RGB-to-YCbCr conversion, 4:2:0 sampling, DCT, quantization, entropy
    coding, or compressed-matrix reconstruction is performed by this API.
    """
    active_profile = profile or ReproductionProfile()
    if not isinstance(active_profile, ReproductionProfile):
        raise TypeError("profile must be a ReproductionProfile instance or None.")
    active_profile.validate()
    plain = _as_rgb_u8(image)
    height, width, _ = plain.shape
    digest = plaintext_sha256(plain)
    first_sequence, second_sequence, third_sequence, _ = generate_sequences(
        height, width, digest, key, active_profile
    )
    kernel = filter_kernel_from_s3(third_sequence, active_profile.chaos_scale)

    permuted = _apply_channel_transform(
        plain,
        lambda channel: rubik_permute_channel(
            channel, first_sequence, second_sequence, active_profile.iterations
        ),
    )
    cipher = _apply_channel_transform(
        permuted,
        lambda channel: filter_diffuse_channel(channel, kernel, active_profile.modulus),
    )
    metadata = CipherMetadata(
        version=METADATA_VERSION,
        plaintext_sha256=digest,
        shape=tuple(int(value) for value in plain.shape),
        profile=asdict(active_profile),
    )
    metadata.validate()
    return cipher, metadata


def decrypt_array(
    cipher: np.ndarray,
    key: KeyMaterial,
    metadata: CipherMetadata,
    *,
    verify_digest: bool = True,
) -> np.ndarray:
    """Decrypt an RGB cipher and optionally verify the recovered plaintext digest.

    ``verify_digest`` defaults to ``True`` so a wrong key, damaged ciphertext, or
    incompatible sidecar cannot silently masquerade as a valid recovery.  This
    check improves operational safety but does not turn the scheme into AEAD.
    """
    if not isinstance(metadata, CipherMetadata):
        raise TypeError("metadata must be a CipherMetadata instance.")
    metadata.validate()
    profile = ReproductionProfile(**metadata.profile)
    profile.validate()
    encrypted = _as_rgb_u8(cipher)
    if tuple(int(value) for value in encrypted.shape) != metadata.shape:
        raise ValueError(
            f"Cipher shape {tuple(encrypted.shape)} does not match metadata shape {metadata.shape}."
        )

    height, width, _ = encrypted.shape
    first_sequence, second_sequence, third_sequence, _ = generate_sequences(
        height, width, metadata.plaintext_sha256, key, profile
    )
    kernel = filter_kernel_from_s3(third_sequence, profile.chaos_scale)
    permuted = _apply_channel_transform(
        encrypted,
        lambda channel: filter_undiffuse_channel(channel, kernel, profile.modulus),
    )
    plain = _apply_channel_transform(
        permuted,
        lambda channel: rubik_unpermute_channel(
            channel, first_sequence, second_sequence, profile.iterations
        ),
    )

    if verify_digest and not hmac.compare_digest(plaintext_sha256(plain), metadata.plaintext_sha256):
        raise IntegrityError(
            "Recovered pixels do not match the sidecar plaintext SHA-256; "
            "check the key, ciphertext, and metadata profile."
        )
    return plain


def _require_lossless_output(path: Path, role: str) -> None:
    """Prevent lossy output formats from breaking exact ciphertext round trips."""
    if path.suffix.lower() not in LOSSLESS_IMAGE_SUFFIXES:
        supported = ", ".join(sorted(LOSSLESS_IMAGE_SUFFIXES))
        raise ValueError(f"{role} must use a lossless image extension: {supported}.")


def _ensure_distinct_paths(input_path: Path, output_path: Path) -> None:
    """Avoid replacing a source image before its paired operation has completed."""
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output paths must be different.")


def load_rgb_image(path: str | Path) -> np.ndarray:
    """Load a file through Pillow and normalize it to a canonical RGB uint8 array."""
    image_path = Path(path)
    if not image_path.is_file():
        raise FileNotFoundError(f"Image file does not exist: {image_path}")
    try:
        with Image.open(image_path) as opened:
            return np.asarray(opened.convert("RGB"), dtype=np.uint8)
    except UnidentifiedImageError as exc:
        raise ValueError(f"Unsupported or corrupt image file: {image_path}") from exc


def _save_rgb_image(image: np.ndarray, path: Path) -> None:
    """Save canonical RGB pixels after creating an explicitly requested directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    Image.fromarray(_as_rgb_u8(image), mode="RGB").save(path)


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key: KeyMaterial,
    profile: ReproductionProfile | None = None,
) -> Path:
    """Encrypt an image file and write ``<cipher-suffix>.json`` metadata beside it.

    Ciphertext output is restricted to lossless formats because JPEG and similar
    codecs modify the byte values needed by the inverse filtering recurrence.
    The returned path is the written metadata sidecar.
    """
    source_path = Path(input_path)
    cipher_path = Path(output_path)
    _ensure_distinct_paths(source_path, cipher_path)
    _require_lossless_output(cipher_path, "Ciphertext output")

    cipher, metadata = encrypt_array(load_rgb_image(source_path), key, profile)
    _save_rgb_image(cipher, cipher_path)
    metadata_path = cipher_path.with_suffix(cipher_path.suffix + ".json")
    metadata_path.write_text(metadata.to_json() + "\n", encoding="utf-8")
    return metadata_path


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key: KeyMaterial,
    metadata_path: str | Path | None = None,
    *,
    verify_digest: bool = True,
) -> Path:
    """Decrypt a lossless ciphertext file with its sidecar and return output path."""
    cipher_path = Path(input_path)
    restored_path = Path(output_path)
    _ensure_distinct_paths(cipher_path, restored_path)
    _require_lossless_output(cipher_path, "Ciphertext input")
    _require_lossless_output(restored_path, "Recovered-image output")
    sidecar_path = (
        Path(metadata_path)
        if metadata_path is not None
        else cipher_path.with_suffix(cipher_path.suffix + ".json")
    )
    if not sidecar_path.is_file():
        raise FileNotFoundError(f"Ciphertext metadata file does not exist: {sidecar_path}")

    metadata = CipherMetadata.from_json(sidecar_path.read_text(encoding="utf-8"))
    plain = decrypt_array(load_rgb_image(cipher_path), key, metadata, verify_digest=verify_digest)
    _save_rgb_image(plain, restored_path)
    return restored_path
