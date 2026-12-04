#!/usr/bin/env python3
"""Launcher for the Agent Hunter Kubernetes operator controller.

Run as a SCRIPT (``python /app/operator/run_controller.py``), not as
``python -m operator.controller.controller``: this package shares its
name with the stdlib ``operator`` module, and a Python that pre-loads
the stdlib module at startup (Debian's ``sitecustomize`` does) would
make the ``-m`` form fail with "'operator' is not a package". This
launcher drops a pre-loaded stdlib ``operator`` from ``sys.modules``
first, puts the repo root on ``sys.path``, and then imports the real
controller. All arguments are passed through to the controller's
``main()`` (see ``--help`` there).
"""

from __future__ import annotations

import sys
from pathlib import Path

# The repo root is the parent of this file's directory (operator/).
REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# If the stdlib `operator` module was pre-loaded at startup, drop it
# so the import below resolves to THIS package. Anything that already
# imported names from it (e.g. `from operator import attrgetter`)
# keeps its own references, and the package's PEP 562 __getattr__
# re-exports the stdlib names for later importers.
_stdlib_operator = sys.modules.get("operator")
if _stdlib_operator is not None and not hasattr(_stdlib_operator, "__path__"):
    del sys.modules["operator"]

from operator.controller.controller import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
