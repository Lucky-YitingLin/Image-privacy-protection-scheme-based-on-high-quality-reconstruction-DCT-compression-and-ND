"""Public Python API for the PaperCrypt research reproduction.

The package exposes the direct RGB encryption stages, file helpers, and the
statistical diagnostics used in the source paper.  It is intentionally small:
the paper's separate DCT compression/reconstruction pipeline is documented but
not silently approximated.
"""

from .core import (
    CipherMetadata,
    IntegrityError,
    KeyMaterial,
    LOSSLESS_IMAGE_SUFFIXES,
    MetadataError,
    ReproductionProfile,
    canonical_image_bytes,
    decrypt_array,
    decrypt_file,
    disturbed_parameters,
    encrypt_array,
    encrypt_file,
    filter_diffuse_channel,
    filter_kernel_from_s3,
    filter_undiffuse_channel,
    generate_key,
    generate_sequences,
    hash_interference,
    lscm_2d,
    load_rgb_image,
    plaintext_sha256,
    rubik_permute_channel,
    rubik_unpermute_channel,
)
from .metrics import (
    adjacent_pixel_correlation,
    channel_entropy,
    differential_statistics,
    image_statistics,
    npcr,
    uaci,
)


__version__ = "0.2.0"

__all__ = [
    "CipherMetadata",
    "IntegrityError",
    "KeyMaterial",
    "LOSSLESS_IMAGE_SUFFIXES",
    "MetadataError",
    "ReproductionProfile",
    "adjacent_pixel_correlation",
    "canonical_image_bytes",
    "channel_entropy",
    "decrypt_array",
    "decrypt_file",
    "differential_statistics",
    "disturbed_parameters",
    "encrypt_array",
    "encrypt_file",
    "filter_diffuse_channel",
    "filter_kernel_from_s3",
    "filter_undiffuse_channel",
    "generate_key",
    "generate_sequences",
    "hash_interference",
    "image_statistics",
    "lscm_2d",
    "load_rgb_image",
    "npcr",
    "plaintext_sha256",
    "rubik_permute_channel",
    "rubik_unpermute_channel",
    "uaci",
]
