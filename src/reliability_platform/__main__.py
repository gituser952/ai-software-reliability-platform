"""Module entrypoint allowing ``python -m reliability_platform`` execution."""

import sys

from reliability_platform.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
