"""fs-sharesift: filesystem secret scanner, built on the sharesift-core detection engine."""

try:
    from ._version import version as __version__
except ImportError:  # pragma: no cover - no git metadata (e.g. a source zip, not a checkout)
    __version__ = "0.0.0+unknown"
