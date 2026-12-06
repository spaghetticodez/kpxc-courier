"""Launcher: ``<venv>/bin/python -I -B <plugin dir>/helper <action> --home <profile home>``.

Python puts this directory first on ``sys.path`` when it runs a directory, also under ``-I``, so the
helper package beside this file is used and nothing has to be installed into the venv except PyNaCl.
"""
import sys

from hermes_keepassxc.envhelper import main

sys.exit(main())
