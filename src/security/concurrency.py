"""Concurrent scan resource protection."""

from contextlib import contextmanager
from threading import BoundedSemaphore


class ScanGate:
    def __init__(self, max_concurrent=1):

        if not isinstance(max_concurrent, int) or max_concurrent < 1:
            raise ValueError("Concurrency limit must be positive.")

        self.max_concurrent = max_concurrent

        self._semaphore = BoundedSemaphore(max_concurrent)

    @contextmanager
    def acquire(self):

        acquired = self._semaphore.acquire(blocking=False)

        try:
            yield acquired

        finally:
            if acquired:
                self._semaphore.release()
