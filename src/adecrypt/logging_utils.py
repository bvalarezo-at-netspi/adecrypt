# -*- coding: utf-8 -*-
"""Centralized logging: one application logger + one logger dedicated to credentials."""
import logging
import os
import sys

log = logging.getLogger("adecrypt")          # application logs
cred = logging.getLogger("adecrypt.cred")     # captured credentials (dedicated file)

_CONFIGURED = False


def setup_logging(logdir, verbose=False):
    """Configure the console + file handlers. Idempotent."""
    global _CONFIGURED
    os.makedirs(logdir, exist_ok=True)
    if _CONFIGURED:
        return logdir
    _CONFIGURED = True

    fmt = logging.Formatter("%(asctime)s %(levelname)-5s %(message)s", "%H:%M:%S")
    level = logging.DEBUG if verbose else logging.INFO

    for lg in (log, cred):
        lg.setLevel(logging.DEBUG)
        lg.propagate = False

    sh = logging.StreamHandler(sys.stdout)
    sh.setLevel(level)
    sh.setFormatter(fmt)
    log.addHandler(sh)
    cred.addHandler(sh)

    fh = logging.FileHandler(os.path.join(logdir, "adecrypt.log"))
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    log.addHandler(fh)

    # dedicated credentials file, easy to grep
    cf = logging.FileHandler(os.path.join(logdir, "credentials.txt"))
    cf.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    cred.addHandler(cf)

    return logdir
