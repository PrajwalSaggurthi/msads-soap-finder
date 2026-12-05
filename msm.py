#!/usr/bin/env python3
"""CLI entrypoint for the Microsoft Advertising SOAP-to-REST Migration Kit."""

from __future__ import annotations

import sys

from msads_migrate.cli import main

if __name__ == "__main__":
    sys.exit(main())
