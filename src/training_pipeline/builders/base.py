"""
Config Builder
==============

Abstract base class for all pipeline step configuration builders.

The default :meth:`build` implementation uses **reflection** to collect
every single-underscore instance attribute (``self._foo``) into a config
dictionary keyed by the attribute name without the leading underscore
(``"foo"``).  Mutable containers are shallow-copied, and objects that
expose a ``to_dict()`` method are serialized automatically.

Subclasses that need a nested or conditional config layout can override
:meth:`build` as usual.

Convenience helpers provided here:

* :meth:`to_json`  — serialize the config to a compact JSON string.
* :meth:`to_pretty_json` — serialize with human-friendly indentation.
"""
from __future__ import annotations

import json
from typing import Any, Dict


class ConfigBuilder:
    """Base class for all pipeline step configuration builders.

    The reflection-based :meth:`build` removes the need for subclasses to
    write boilerplate serialization code.  Subclasses with complex or
    nested output formats can still override :meth:`build`.
    """

    # ------------------------------------------------------------------
    # Build (reflection-based default)
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        """Return the complete config dict for a processing script.

        The default implementation iterates over every instance attribute
        whose name starts with a single underscore, strips the prefix,
        and adds it to the output dictionary.  Lists and dicts are
        shallow-copied; objects with a ``to_dict()`` method are
        serialized via that method.

        Override this in subclasses that require nested or conditional
        config layouts.
        """
        result: Dict[str, Any] = {}
        for key, value in vars(self).items():
            if not key.startswith("_") or key.startswith("__"):
                continue
            name = key[1:]  # strip leading underscore
            result[name] = self._serialize_value(value)
        return result

    # ------------------------------------------------------------------
    # Serialization helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _serialize_value(value: Any) -> Any:
        """Shallow-copy mutables and serialize ``to_dict()`` objects."""
        if isinstance(value, list):
            return [
                item.to_dict() if hasattr(item, "to_dict") else item
                for item in value
            ]
        if isinstance(value, dict):
            return dict(value)
        if hasattr(value, "to_dict"):
            return value.to_dict()
        return value

    def to_json(self, **kwargs: Any) -> str:
        """Serialize the :meth:`build` output to a JSON string.

        Any extra *kwargs* are forwarded to :func:`json.dumps`.
        """
        return json.dumps(self.build(), **kwargs)

    def to_pretty_json(self, indent: int = 2) -> str:
        """Serialize the :meth:`build` output with indentation."""
        return json.dumps(self.build(), indent=indent)

    # ------------------------------------------------------------------
    # Dunder helpers
    # ------------------------------------------------------------------

    def __len__(self) -> int:
        """Number of top-level keys in the built config."""
        return len(self.build())

    def __repr__(self) -> str:
        cls = type(self).__name__
        fields = ", ".join(
            f"{k[1:]}={v!r}"
            for k, v in vars(self).items()
            if k.startswith("_") and not k.startswith("__")
        )
        return f"{cls}({fields})"
