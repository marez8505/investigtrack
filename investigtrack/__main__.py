"""
__main__.py — Allows running the package directly with:
  python -m investigtrack <command>

TEACHABLE MOMENT:
  When Python sees `python -m package_name`, it looks for __main__.py
  inside the package and runs it. This is the standard pattern for
  making a Python package executable as a command.
"""

from .cli import run_cli

if __name__ == "__main__":
    run_cli()
