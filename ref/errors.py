class Unsupported(Exception):
    """A construct the reference implementation does not model."""


class OperatorError(Exception):
    """An operator failed at runtime (v2: operator returns -1)."""
