"""One place that tells the time, so tests can move it."""
import time


def now() -> int:
    return int(time.time())
