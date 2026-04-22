#!/usr/bin/env python3

from __future__ import annotations

import sys

from security_triage import main


if __name__ == "__main__":
    raise SystemExit(main(["scan", *sys.argv[1:]]))
