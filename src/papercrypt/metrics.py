"""Statistical diagnostics used in the paper's cryptanalysis experiments.

The functions in this module implement the common image-cipher diagnostics
reported in Section 3.2 of Lin et al. (2024): Shannon information entropy,
NPCR, UACI, and adjacent-pixel Pearson correlation.  They are diagnostics for
research comparison, not proofs of cryptographic security.  In particular,
NPCR/UACI should normally compare *two ciphertexts* produced from plaintexts
that differ in one pixel.
"""

from __future__ import annotations

from typing import Literal

import numpy as np

from .core import _as_rgb_u8


ChannelDirection = Literal["horizontal", "vertical", "diagonal", "anti_diagonal"]
"""Directions accepted by :func:`adjacent_pixel_correlation`."""

CHANNEL_NAMES = ("red", "green", "blue")
"""Stable channel names used in JSON-friendly diagnostic results."""

CORRELATION_DIRECTIONS: tuple[ChannelDirection, ...] = (
    "horizontal",
    "vertical",
    "diagonal",
    "anti_diagonal",
)


def channel_entropy(image: np.ndarray) -> np.ndarray:
    """Return Shannon entropy in bits for the three RGB channels.

    For each channel, the histogram has 256 bins and zero-probability bins are
    omitted from ``-sum(p * log2(p))``.  A perfectly uniform 8-bit channel has
    entropy 8; natural images generally have a lower value.
    """
    array = _as_rgb_u8(image)
    result = np.empty(3, dtype=np.float64)
    for channel_index in range(3):
        counts = np.bincount(array[:, :, channel_index].ravel(), minlength=256)
        probabilities = counts[counts > 0].astype(np.float64) / array.shape[0] / array.shape[1]
        result[channel_index] = -float(np.sum(probabilities * np.log2(probabilities)))
    return result


def _require_same_shape(first: np.ndarray, second: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Normalize two RGB images and enforce the pairwise metric precondition."""
    first_array = _as_rgb_u8(first)
    second_array = _as_rgb_u8(second)
    if first_array.shape != second_array.shape:
        raise ValueError(
            f"Images must have identical RGB shapes; got {first_array.shape} and {second_array.shape}."
        )
    return first_array, second_array


def npcr(first: np.ndarray, second: np.ndarray) -> np.ndarray:
    """Return NPCR percentages per channel (Eq. (56) in the paper).

    ``first`` and ``second`` should be ciphertexts corresponding to a one-pixel
    plaintext change when measuring resistance to differential attacks.
    """
    first_array, second_array = _require_same_shape(first, second)
    changed = first_array != second_array
    pixels = first_array.shape[0] * first_array.shape[1]
    return 100.0 * np.count_nonzero(changed, axis=(0, 1)) / pixels


def uaci(first: np.ndarray, second: np.ndarray) -> np.ndarray:
    """Return UACI percentages per channel (Eq. (56) in the paper)."""
    first_array, second_array = _require_same_shape(first, second)
    # int16 prevents uint8 subtraction from wrapping before abs() is applied.
    difference = np.abs(first_array.astype(np.int16) - second_array.astype(np.int16))
    return 100.0 * np.mean(difference.astype(np.float64), axis=(0, 1)) / 255.0


def _adjacent_arrays(array: np.ndarray, direction: ChannelDirection) -> tuple[np.ndarray, np.ndarray]:
    """Select aligned neighboring samples for one of the four paper directions."""
    if direction == "horizontal":
        return array[:, :-1, :], array[:, 1:, :]
    if direction == "vertical":
        return array[:-1, :, :], array[1:, :, :]
    if direction == "diagonal":
        return array[:-1, :-1, :], array[1:, 1:, :]
    if direction == "anti_diagonal":
        return array[:-1, 1:, :], array[1:, :-1, :]
    raise ValueError(
        "direction must be one of: horizontal, vertical, diagonal, anti_diagonal."
    )


def _pearson_per_channel(first: np.ndarray, second: np.ndarray) -> np.ndarray:
    """Calculate Pearson coefficients, returning NaN for a zero-variance pair."""
    left = first.reshape(-1, 3).astype(np.float64)
    right = second.reshape(-1, 3).astype(np.float64)
    left_centered = left - left.mean(axis=0)
    right_centered = right - right.mean(axis=0)
    numerator = np.sum(left_centered * right_centered, axis=0)
    denominator = np.sqrt(
        np.sum(left_centered * left_centered, axis=0)
        * np.sum(right_centered * right_centered, axis=0)
    )
    result = np.full(3, np.nan, dtype=np.float64)
    valid = denominator > 0
    result[valid] = numerator[valid] / denominator[valid]
    return result


def adjacent_pixel_correlation(
    image: np.ndarray,
    direction: ChannelDirection = "horizontal",
    *,
    sample_size: int | None = None,
    seed: int | None = 0,
) -> np.ndarray:
    """Return adjacent-pixel Pearson correlation for the requested direction.

    By default all available pairs are used, which is deterministic and avoids
    the paper's unspecified random sampling seed.  ``sample_size`` can be set to
    the paper's 3000-pair protocol; sampling is without replacement and uses
    ``seed`` for reproducibility.
    """
    array = _as_rgb_u8(image)
    left, right = _adjacent_arrays(array, direction)
    left = left.reshape(-1, 3)
    right = right.reshape(-1, 3)
    pair_count = left.shape[0]
    if sample_size is not None and (
        isinstance(sample_size, bool) or not isinstance(sample_size, int) or sample_size < 1
    ):
        raise ValueError("sample_size must be a positive integer or None.")
    if pair_count == 0:
        # There is no Pearson coefficient for a direction that has no neighbor
        # pairs (for example, horizontal pairs in a one-column image).  Returning
        # NaN keeps ``image_statistics`` serializable and comparable across shapes.
        return np.full(3, np.nan, dtype=np.float64)
    if sample_size is not None:
        if sample_size < pair_count:
            generator = np.random.default_rng(seed)
            indices = generator.choice(pair_count, size=sample_size, replace=False)
            left = left[indices]
            right = right[indices]
    return _pearson_per_channel(left, right)


def image_statistics(
    image: np.ndarray,
    *,
    correlation_sample_size: int | None = None,
    seed: int | None = 0,
) -> dict[str, object]:
    """Return JSON-friendly entropy and four-direction correlation diagnostics."""
    array = _as_rgb_u8(image)
    entropy = channel_entropy(array)
    correlations = {
        direction: adjacent_pixel_correlation(
            array,
            direction,
            sample_size=correlation_sample_size,
            seed=seed,
        )
        for direction in CORRELATION_DIRECTIONS
    }

    def serializable(values: np.ndarray) -> list[float | None]:
        """Convert NumPy values to strict JSON numbers, using null for NaN."""
        return [float(value) if np.isfinite(value) else None for value in values]

    return {
        "shape": [int(value) for value in array.shape],
        "entropy_bits": serializable(entropy),
        "adjacent_correlation": {
            direction: serializable(values) for direction, values in correlations.items()
        },
    }


def differential_statistics(first: np.ndarray, second: np.ndarray) -> dict[str, list[float]]:
    """Return JSON-friendly per-channel NPCR and UACI for a ciphertext pair."""
    return {
        "npcr_percent": [float(value) for value in npcr(first, second)],
        "uaci_percent": [float(value) for value in uaci(first, second)],
    }
