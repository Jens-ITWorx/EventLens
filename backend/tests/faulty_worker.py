"""The real analysis worker, made to fail on one record: ``faulty_worker.py <crash|hang|panic> <record id>``."""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import parser, worker

mode, target = sys.argv[1], int(sys.argv[2])
original = parser._safe_record_id


class Panic(BaseException):
    """Like pyo3's PanicException, not an ``Exception``."""


def failing(value):
    if value == target or target < 0:
        if mode == "crash":
            os._exit(134)  # like abort(), without a crash dialog on a developer's PC
        if mode == "panic":
            raise Panic("private record content")
        time.sleep(60)
    return original(value)


parser._safe_record_id = failing
sys.exit(worker.main())
