#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Install-free launcher: `sudo python3 adecrypt.py https ...`

Lets you use the tool directly from the folder, without `pip install`.
Adds src/ to the path then calls the package CLI.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from adecrypt.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
