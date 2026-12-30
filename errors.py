"""Fixed, content-free guidance: never display a server's exception text."""


import fcntl
import os
import re
from contextlib import contextmanager
from pathlib import Path

from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.client import spool
from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.collectors.policy import SourceDenied

from . import config

BUSY_CODES = frozenset({'PLUGIN_BUSY', 'SPOOL_BUSY'})

# Only fixed local RuntimeError codes are eligible; never arbitrary message text.
LOCAL_CODES = frozenset({
    'ALREADY_CONFIGURED', 'ALREADY_CONFIGURED_OR_EXCHANGE_UNCERTAIN',
    'RUN_HERMES_FIRST', 'ENROLLMENT_UNAVAILABLE_ASK_FOR_FRESH_CODE',
    'ENROLLMENT_RESPONSE_INVALID', 'DAEMON_BELONGS_TO_DIFFERENT_HERMES_PROFILE',
    'DAEMON_NOT_FOUND', 'DAEMON_IDENTITY_MISMATCH', 'DAEMON_READ_KEY_MISSING',
    'CREDENTIAL_INVALID', 'PRIVATE_FILE_UNSAFE', 'DAEMON_MIGRATION_FAILED',
    'DAEMON_LAYOUT_AMBIGUOUS_USE_EXPLICIT_ROOT', 'SCHEDULER_CHANGED',
    'DAEMON_STOP_UNVERIFIED', 'MCP_REMOVAL_FAILED', 'LEGACY_HISTORY_NEEDS_SUPPORT',
    'SOURCE_ROW_MISSING', 'SOURCE_ROW_SIZE_LIMIT', 'SOURCE_READ_TIMEOUT',
    'SOURCE_CHANGED', 'HERMES_SCHEMA_UNSUPPORTED', 'SOURCE_NOT_READONLY',
    'SOURCE_PATH_UNSAFE', 'SOURCE_NOT_REGULAR', 'SOURCE_CREDENTIAL_NAME'})


def cause(error, *, native_id=None):
    """No repr/message, locals, absolute paths, or foreign traceback frames."""
    code = getattr(error, 'code', None)
    if not isinstance(code, str) or not re.fullmatch(r'[A-Z][A-Z0-9_]{1,79}', code):
        code = str(error) if (type(error) is RuntimeError or isinstance(error, SourceDenied)) and str(error) in LOCAL_CODES else None
    frames = []
    plugin = Path(__file__).resolve().parent
    client = Path(spool.__file__).resolve().parent
    collectors = client.parent/'collectors'
    tb = error.__traceback__
    while tb:
        path = Path(tb.tb_frame.f_code.co_filename).resolve()
        if any(path.is_relative_to(base) for base in (plugin, client, collectors)):
            frames.append(f'{path.name}:{tb.tb_lineno} {tb.tb_frame.f_code.co_name}')
        tb = tb.tb_next
    value = {'exception': type(error).__name__, 'frames': frames[-4:]}
    if code:
        value['code'] = code
    native_id = native_id if native_id is not None else getattr(error, 'native_id', None)
    if type(native_id) is int:
        value['native_id'] = native_id
    return value


def describe(value):
    label = value.get('code') or value['exception']
    if 'native_id' in value:
        label += '; native ID '+str(value['native_id'])
    return label + ('; '+ ' <- '.join(value['frames']) if value['frames'] else '')


@contextmanager
def status_lock(home):
    # Independent of the sync lease: even a failed lease acquisition can record
    # a cause without overwriting a concurrent owner's successful snapshot.
    fd = os.open(config.root(home)/'.status.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def save_failure(home, error):
    if getattr(error, 'code', None) in BUSY_CODES:
        return None
    value = cause(error)
    path = config.root(home)/'status.json'
    with status_lock(home):
        try:
            previous = config.read_private(path)
        except (FileNotFoundError, ValueError):
            previous = {}
        previous.update(last_cause=value, last_error=describe(value), last_error_code=value.get('code'))
        config.write_private(path, previous)
    return value


def guidance(code):
    if code == 'SOURCE_CHANGED':
        return ('The Hermes database at the configured path is not the file Chatstone was set up with. '
                'Queued data is kept.')
    if code == 'QUOTA_EXCEEDED':
        return ('Server quota refused this upload. Queued data is kept. Ask the operator to restore '
                'the allowance, then run hermes chatstone resume for a recorded quota refusal.')
    if code == 'INGEST_CAPACITY_EXCEEDED':
        return ('Server capacity refused this upload. Queued data is kept. Ask the operator '
                'to raise the device/tenant allowance or free server capacity; sync retries automatically.')
    if code in ('UNAUTHORIZED', 'FORBIDDEN', 'INVALID_KEY', 'KEY_REVOKED', 'INGEST_DISABLED'):
        return ('Server refused device access. Queued data is kept. Ask the operator to restore '
                'this device\'s ingest access; do not re-enroll or delete its queue.')
    if code in ('RATE_LIMITED', 'SERVICE_UNAVAILABLE', 'DEADLINE_EXCEEDED', 'REQUEST_TIMEOUT'):
        return 'Server temporarily unavailable or busy. Queued data is kept; sync retries automatically.'
    if code in ('DELIVERY_REFUSED', 'SPOOL_REJECTED', 'INVALID_RECORD', 'INVALID_ACK'):
        return ('Server refused or could not confirm an upload. Queued data is kept. '
                'Ask support to inspect the refusal; do not delete the queue.')
    return ('Sync unavailable. Queued data is kept. Check connectivity and device access; '
            'if this persists, ask support. Run hermes chatstone status.')
