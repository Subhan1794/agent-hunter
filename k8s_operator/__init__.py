"""Agent Hunter Kubernetes operator package.

The package is named ``k8s_operator`` (not ``operator``) on purpose:
``operator`` is a Python standard-library module, and a package with
that name breaks plain ``pytest`` collection — the stdlib module is
imported first by pytest's own startup imports, so ``from
operator.controller import ...`` fails with "'operator' is not a
package" (CI run #71, 2026-12-05). The rename in v0.5.0 fixes that;
there is no name-collision shim anymore.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.5.0"
