"""Command-line interface for encryption, decryption, key generation, and metrics."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from . import __version__
from .core import (
    IntegrityError,
    KeyMaterial,
    ReproductionProfile,
    decrypt_file,
    encrypt_file,
    generate_key,
    load_rgb_image,
)
from .metrics import differential_statistics, image_statistics


def _parse_key(text: str) -> KeyMaterial:
    """Parse the six comma-separated values accepted by ``--key``."""
    try:
        values = [float(piece.strip()) for piece in text.split(",")]
        return KeyMaterial.from_iterable(values)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(
            "a key must contain exactly six finite comma-separated real numbers"
        ) from exc


def _load_key(args: argparse.Namespace) -> KeyMaterial:
    """Load a key from the mutually exclusive inline or JSON-file option."""
    if args.key is not None:
        return _parse_key(args.key)
    if args.key_file is None:
        # The parser normally prevents this; keeping the guard makes the helper
        # safe when called directly from a test or another Python program.
        raise ValueError("Provide either --key or --key-file.")

    key_path = Path(args.key_file)
    try:
        document = json.loads(key_path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("key file root must be a JSON object")
        return KeyMaterial.from_iterable(document["key"])
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read key file {key_path}: {exc}") from exc


def _add_key_options(parser: argparse.ArgumentParser) -> None:
    """Add the required, mutually exclusive key sources to a subcommand."""
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--key", help="Six comma-separated floating-point key values")
    group.add_argument("--key-file", help="JSON file produced by generate-key")


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI parser without parsing process-global arguments."""
    parser = argparse.ArgumentParser(
        prog="papercrypt",
        description=(
            "Research reproduction of the direct RGB encryption stages in "
            "Lin et al. (ESWA 2024)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate_parser = subparsers.add_parser(
        "generate-key", help="Generate six floating-point key components"
    )
    generate_parser.add_argument("-o", "--output", help="Optional JSON key-file path")
    generate_parser.add_argument(
        "--force",
        action="store_true",
        help="Allow replacing an existing key file (use with care)",
    )

    encrypt_parser = subparsers.add_parser(
        "encrypt", help="Encrypt an RGB image without the paper's compression stages"
    )
    encrypt_parser.add_argument("input", help="Input image path")
    encrypt_parser.add_argument("output", help="Lossless ciphertext image path")
    _add_key_options(encrypt_parser)
    encrypt_parser.add_argument(
        "--iterations",
        type=int,
        default=1,
        help="Rubik iteration count (the paper does not fix one universal value)",
    )
    encrypt_parser.add_argument(
        "--component",
        choices=("x", "y"),
        default="x",
        help="2D-LSCM scalar component used as S1/S2",
    )
    encrypt_parser.add_argument(
        "--chaos-scale",
        type=int,
        default=10**14,
        help="Integer scale used for real-to-byte and three-bit conversion",
    )

    decrypt_parser = subparsers.add_parser(
        "decrypt", help="Decrypt a ciphertext produced by this implementation"
    )
    decrypt_parser.add_argument("input", help="Lossless ciphertext image path")
    decrypt_parser.add_argument("output", help="Lossless recovered-image path")
    _add_key_options(decrypt_parser)
    decrypt_parser.add_argument(
        "--metadata",
        help="Sidecar metadata JSON; defaults to INPUT plus '.json'",
    )
    decrypt_parser.add_argument(
        "--no-verify",
        action="store_true",
        help="Skip the plaintext digest check (diagnostics only; not recommended)",
    )

    analyze_parser = subparsers.add_parser(
        "analyze", help="Report entropy and adjacent-pixel statistics for an image"
    )
    analyze_parser.add_argument("image", help="Image to analyze")
    analyze_parser.add_argument(
        "--reference",
        help="Optional same-shaped image for NPCR/UACI comparison (usually a ciphertext pair)",
    )
    analyze_parser.add_argument(
        "--samples",
        type=int,
        default=None,
        help="Adjacent-pixel sample count; default uses every available pair",
    )
    analyze_parser.add_argument(
        "--seed",
        type=int,
        default=0,
        help="Random seed when --samples is smaller than the available pair count",
    )
    analyze_parser.add_argument("--indent", type=int, default=2, help="JSON indentation width")

    return parser


def _write_key_file(path: Path, key: KeyMaterial, *, force: bool) -> None:
    """Write a clearly labeled key document, refusing accidental overwrites."""
    if path.exists() and not force:
        raise FileExistsError(f"Key file already exists: {path}; pass --force to replace it.")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"format": "papercrypt-key-v1", "key": list(key.as_tuple())}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the requested subcommand and return a shell-friendly status code."""
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate-key":
            key = generate_key()
            if args.output:
                _write_key_file(Path(args.output), key, force=args.force)
                print(f"key file: {args.output}")
            else:
                print(json.dumps({"format": "papercrypt-key-v1", "key": list(key.as_tuple())}, indent=2))
            return 0

        if args.command == "encrypt":
            key = _load_key(args)
            profile = ReproductionProfile(
                iterations=args.iterations,
                chaos_scale=args.chaos_scale,
                scalar_component=args.component,
            )
            metadata_path = encrypt_file(args.input, args.output, key, profile)
            print(f"ciphertext: {args.output}")
            print(f"metadata:   {metadata_path}")
            return 0

        if args.command == "decrypt":
            key = _load_key(args)
            restored_path = decrypt_file(
                args.input,
                args.output,
                key,
                args.metadata,
                verify_digest=not args.no_verify,
            )
            print(f"plaintext: {restored_path}")
            return 0

        if args.command == "analyze":
            image = load_rgb_image(args.image)
            report = image_statistics(
                image,
                correlation_sample_size=args.samples,
                seed=args.seed,
            )
            if args.reference:
                report["differential"] = differential_statistics(
                    image, load_rgb_image(args.reference)
                )
            print(json.dumps(report, indent=args.indent, allow_nan=False))
            return 0

        # ``argparse`` marks the subcommand required, so this is defensive only.
        raise ValueError(f"Unknown command: {args.command}")
    except (OSError, TypeError, ValueError, IntegrityError) as exc:
        print(f"papercrypt: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised by the console script.
    raise SystemExit(main())
