"""TARA: a model-agnostic authorization layer for AI agents.

The modules in this package import one another by bare name (``from core import ...``) so they
also run directly from a source checkout. Putting this directory on ``sys.path`` lets the same
imports work when TARA is installed with pip.
"""
import os
import shutil
import sys

__version__ = "0.2.0"

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)


def init_home(argv=None):
    """`tara-init`: create TARA's home directory (TARA_HOME, default ~/.tara) with a starter policy."""
    from core import POLICY_PATH, ROOT

    os.makedirs(ROOT, exist_ok=True)
    if os.path.exists(POLICY_PATH):
        print(f"TARA home already has a policy: {POLICY_PATH}")
        return 0
    shutil.copyfile(os.path.join(_HERE, "policy.example.yaml"), POLICY_PATH)
    print(f"Created {POLICY_PATH}\nEdit it, then start the server with: tara-server")
    return 0
