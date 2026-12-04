#!/usr/bin/env python3
"""Launcher for the Agent Hunter Kubernetes operator controller.

Run as a SCRIPT (``python /app/k8s_operator/run_controller.py``), not
as ``python -m k8s_operator.controller.controller``: the Deployment
entrypoint uses this form. The launcher puts the repo root on
``sys.path`` so the ``k8s_operator`` package resolves, then calls the
controller's ``main()``. All arguments are passed through (see
``--help`` there).

The package is named ``k8s_operator`` rather than ``operator`` so it
never collides with the Python standard-library ``operator`` module
(see ``k8s_operator/__init__.py``).
"""

from __future__ import annotations

import sys
from pathlib import Path

# The repo root is the parent of this file's directory (k8s_operator/).
REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from k8s_operator.controller.controller import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
