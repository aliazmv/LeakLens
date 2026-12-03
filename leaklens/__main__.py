"""``python -m leaklens``: run the CLI without the console script.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

The generated pre-commit hook calls ``<python> -m leaklens scan --staged`` so it
keeps working when the virtual environment is not active and the ``leaklens``
console script is not on PATH. This module is what makes that invocation work.
"""

from __future__ import annotations

from leaklens.cli import app

if __name__ == "__main__":
    app()
