"""Allow ``python -m papercrypt`` to invoke the same CLI as ``papercrypt``."""

from .cli import main


if __name__ == "__main__":  # pragma: no cover - exercised by Python itself.
    raise SystemExit(main())
