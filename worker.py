"""Hermes lifecycle observer; network work never executes on the hook path."""
import sys
import threading
import time
from pathlib import Path

from .config import load, root
from .errors import BUSY_CODES, describe, save_failure
from .runtime import sync


def _retire_previous(home):
    # 0.1.17/18 registered no unload callback. Their forever-loop holds the
    # worker through its bound target and looks up self.kick on each wake.
    # Only disarm clocks from this file and profile, never a namesake thread.
    for thread in threading.enumerate():
        if thread.name != 'chatstone-clock':
            continue
        target = getattr(thread, '_target', None)
        owner = getattr(target, '__self__', None)
        code = getattr(target, '__code__', None)
        if (not code or code.co_qualname != 'Worker._periodic'
                or Path(code.co_filename).resolve() != Path(__file__).resolve()
                or getattr(owner, 'ticker', None) is not thread
                or Path(owner.home).resolve() != Path(home).resolve()):
            continue
        if hasattr(owner, 'stop'):
            owner.stop()
        else:
            # A legacy daemon cannot return from its loop. Leave it inert;
            # raising SystemExit would trip Desktop's thread crash reporter.
            owner.kick = lambda *args, **kwargs: None
            owner.next_retry = float('inf')


class Worker:
    def __init__(self, home):
        self.home = home
        self.lock = threading.Lock()
        self.ticker = None
        self.stopped = threading.Event()
        self.next_retry = 0
        self.failures = 0

    def start(self):
        if self.ticker is None and not self.stopped.is_set():
            _retire_previous(self.home)
            self.ticker = threading.Thread(target=self._periodic, daemon=True, name='chatstone-clock')
            self.ticker.start()

    def stop(self):
        self.stopped.set()

    def kick(self, *args, **kwargs):
        del args, kwargs
        if self.stopped.is_set() or not (root(self.home)/'credentials.json').exists():
            return
        self.start()
        if time.monotonic() < self.next_retry or not self.lock.acquire(blocking=False):
            return
        try:
            # Finite non-daemon work preserves final CLI/cron turns at process exit.
            threading.Thread(target=self._work, daemon=False, name='chatstone-sync').start()
        except RuntimeError:
            self.lock.release()

    def _periodic(self):
        while not self.stopped.wait(30):
            self.kick()

    def _work(self):
        try:
            from .cli import lease, save_success
            # Let Hermes commit its final persisted row before reading the tail.
            time.sleep(.5)
            if self.stopped.is_set():
                return
            with lease(self.home):
                value = sync(load(self.home))
                save_success(self.home, value)
            self.failures = 0
        except Exception as error:  # noqa: BLE001 -- no private exception text
            if getattr(error, 'code', None) in BUSY_CODES:
                return  # Another owner is working; retry on the normal next tick.
            self.failures += 1
            self.next_retry = time.monotonic()+min(300, 2**min(self.failures, 8))
            try:
                value = save_failure(self.home, error)
            except Exception as saving_error:  # noqa: BLE001 -- content-free fallback
                print('Chatstone: '+type(error).__name__+'; status write: '+type(saving_error).__name__,
                      file=sys.stderr)
            else:
                print('Chatstone: '+describe(value), file=sys.stderr)
        finally:
            self.lock.release()
