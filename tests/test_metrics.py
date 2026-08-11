"""Unit tests for the paper-inspired cryptanalysis statistics helpers."""

from __future__ import annotations

import numpy as np
import pytest

from papercrypt import (
    adjacent_pixel_correlation,
    channel_entropy,
    differential_statistics,
    image_statistics,
    npcr,
    uaci,
)


def test_entropy_of_uniform_eight_bit_channels() -> None:
    """Every value occurring equally often produces the ideal eight-bit entropy."""
    values = np.tile(np.arange(256, dtype=np.uint8), (4, 1))
    image = np.stack([values, values, values], axis=2)

    np.testing.assert_allclose(channel_entropy(image), [8.0, 8.0, 8.0])


def test_npcr_and_uaci_follow_their_percent_definitions() -> None:
    """A black-versus-white pair differs at every pixel by the maximum intensity."""
    first = np.zeros((3, 4, 3), dtype=np.uint8)
    second = np.full((3, 4, 3), 255, dtype=np.uint8)

    np.testing.assert_allclose(npcr(first, second), [100.0, 100.0, 100.0])
    np.testing.assert_allclose(uaci(first, second), [100.0, 100.0, 100.0])
    assert differential_statistics(first, second)["npcr_percent"] == [100.0, 100.0, 100.0]


def test_adjacent_correlation_supports_sampling_and_constant_channels() -> None:
    """Sampling is reproducible and Pearson correlation is undefined for constants."""
    rng = np.random.default_rng(7)
    image = rng.integers(0, 256, size=(20, 30, 3), dtype=np.uint8)

    first = adjacent_pixel_correlation(image, "diagonal", sample_size=100, seed=8)
    second = adjacent_pixel_correlation(image, "diagonal", sample_size=100, seed=8)
    np.testing.assert_allclose(first, second)

    constant = np.zeros((4, 4, 3), dtype=np.uint8)
    assert np.all(np.isnan(adjacent_pixel_correlation(constant, "horizontal")))


def test_statistics_is_json_friendly() -> None:
    """The CLI-ready report contains Python lists rather than NumPy scalars."""
    image = np.arange(12 * 9 * 3, dtype=np.uint8).reshape(12, 9, 3)
    report = image_statistics(image, correlation_sample_size=20, seed=9)

    assert report["shape"] == [12, 9, 3]
    assert len(report["entropy_bits"]) == 3
    assert set(report["adjacent_correlation"]) == {
        "horizontal",
        "vertical",
        "diagonal",
        "anti_diagonal",
    }

    tiny_report = image_statistics(np.zeros((1, 1, 3), dtype=np.uint8))
    assert tiny_report["adjacent_correlation"]["horizontal"] == [None, None, None]


def test_pair_metrics_require_matching_shapes() -> None:
    """Differential equations are only meaningful for same-sized ciphertext pairs."""
    first = np.zeros((2, 2, 3), dtype=np.uint8)
    second = np.zeros((2, 3, 3), dtype=np.uint8)

    with pytest.raises(ValueError, match="identical RGB shapes"):
        npcr(first, second)
