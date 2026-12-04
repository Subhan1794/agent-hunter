"""Agent Hunter Kubernetes operator package.

WARNING — name collision: this package is named ``operator``, the same
as the Python standard library module. Two things keep that safe:

1. The stdlib ``operator`` module's public names are re-exported here
   LAZILY via PEP 562 ``__getattr__`` (the stdlib file is read and
   executed into this namespace on first access), so code that does
   ``from operator import attrgetter`` (``typing``, ``collections``,
   ``enum`` and friends) keeps working after this package is imported.
   This module itself imports NOTHING at the top level, so the lazy
   load can never deadlock on the import chain that triggered it.
2. A Python that pre-loads the stdlib ``operator`` at startup
   (Debian's ``sitecustomize`` does) cannot import this package with
   a plain ``import operator`` — the launcher
   ``operator/run_controller.py`` drops the pre-loaded stdlib module
   from ``sys.modules`` first. The ``.venv`` interpreter used for
   local development does not pre-load it.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.5.0"


def __getattr__(name: str) -> object:  # PEP 562 — lazy stdlib operator re-export
    if name.startswith("__"):
        raise AttributeError(f"module 'operator' has no attribute {name!r}")
    if "_stdlib_operator_loaded" not in globals():
        globals()["_stdlib_operator_loaded"] = True
        import os  # already loaded by interpreter startup; no new chain

        stdlib_path = os.path.join(os.path.dirname(os.__file__), "operator.py")
        namespace: dict[str, object] = {"__name__": "_agenthunter_stdlib_operator"}
        with open(stdlib_path, encoding="utf-8") as handle:
            exec(compile(handle.read(), stdlib_path, "exec"), namespace)
        all_names = namespace.get("__all__", [])
        if isinstance(all_names, list):
            extra = [key for key in all_names if isinstance(key, str)]
            for key in extra:
                globals().setdefault(key, namespace[key])
            globals()["__all__"] = sorted(
                set(globals().get("__all__", [])) | set(extra)
            )
    try:
        return globals()[name]
    except KeyError:
        raise AttributeError(f"module 'operator' has no attribute {name!r}") from None
