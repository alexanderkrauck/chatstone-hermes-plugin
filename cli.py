"""Native `hermes chatstone` commands; keys and codes never enter argv/logs."""
import fcntl
import getpass
import json
import os
import re
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import httpx

from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.client.spool import Spool
from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.client.transport import TOKEN, Client, ClientError, decode_json, encode_json

from .config import load, read_private, root, write_private
from .runtime import initialize, open_spool, retry_skipped, snapshot, sync


@contextmanager
def lease(home, *, wait=False):
    path = root(home)/'.lock'
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        end = time.monotonic() + (40 if wait else 0)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise ClientError('PLUGIN_BUSY') from None
                time.sleep(.1)
        yield
    finally:
        os.close(fd)


def setup(parser):
    parser.add_argument('action', choices=['login','backfill','resume','status','diagnose','adopt-daemon','logout'])
    parser.add_argument('--daemon-root', type=Path,
        help='Explicit older/custom daemon layout (never inferred from another Hermes profile)')


def login(home):
    folder = root(home)
    if (folder/'credentials.json').exists() or (folder/'enrollment-started.json').exists():
        raise RuntimeError('ALREADY_CONFIGURED_OR_EXCHANGE_UNCERTAIN')
    from .migration import discover
    old = discover()
    if old is not None:
        adopt(home, old)
        return
    origin = os.environ.get('CHATSTONE_SERVER_URL', 'https://api.chatstone.goedly.com').rstrip('/')
    Client(origin)
    source = Path(home)/'state.db'
    if source.is_symlink():
        raise RuntimeError('RUN_HERMES_FIRST')
    if not source.exists():
        from hermes_state import SessionDB
        SessionDB(source).close()  # Native empty schema; no fabricated session/message.
    if not source.is_file():
        raise RuntimeError('RUN_HERMES_FIRST')
    # Hidden TTY only: getpass must never fall back to piped stdin.
    code = os.environ.pop('CHATSTONE_ENROLLMENT_CODE', None)
    if not code:
        with open('/dev/tty', 'w') as terminal:
            code = getpass.getpass('One-time enrollment code: ', stream=terminal)
    write_private(folder/'enrollment-started.json', {'started':True})
    with httpx.Client(timeout=15, trust_env=False, follow_redirects=False) as client:
        response = client.post(origin+'/api/v1/enroll', json={'code':code})
    del code
    if response.status_code != 200:
        raise RuntimeError('ENROLLMENT_UNAVAILABLE_ASK_FOR_FRESH_CODE')
    value = response.json()
    if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}',value.get('device',''))
            or value.get('sources') != ['hermes'] or not all(
                TOKEN.fullmatch(value.get(k,'')) for k in ('ingest_key','read_key'))):
        raise RuntimeError('ENROLLMENT_RESPONSE_INVALID')
    # Persist returned credentials BEFORE source preparation (a consumed code cannot be replayed).
    config = {'device': value['device'], 'origin': origin, 'ingest_key': value['ingest_key'],
        'read_key': value['read_key'], 'source_path': str(source), 'spool_path': str(folder/'spool')}
    with Spool(config['spool_path'], source='hermes', host=config['device'], destination=origin,
               max_bytes=1073741824, max_pending=10000) as spool:
        config['install_id'] = spool.install_id
        write_private(folder/'credentials.json', config)
        initialize(spool, source)
    (folder/'enrollment-started.json').unlink()
    print('Chatstone device: '+config['device']+'. Live sync enabled; run hermes chatstone backfill for history.')


def status(home):
    config = load(home)
    try:
        saved = read_private(root(home)/'status.json')
    except FileNotFoundError:
        saved = {}
    with open_spool(config) as spool:
        initialize(spool, config['source_path'])
        counts = snapshot(spool)
        row = spool._db.execute('SELECT remaining,admitted,enabled FROM plugin_backfill').fetchone()
        stage = spool.path.with_name(spool.path.name+'.acquisition')
        phase = None
        if stage.exists():
            from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.client.hermes_acquisition import Acquisition
            phase = Acquisition(spool, Path(config['source_path'])).status()['phase']
    print('Device: '+config['device'])
    print('Last sync: '+str(saved.get('last_sync','not yet')))
    print('Spool: '+str(counts['pending'])+' waiting; '+str(counts['rejected'])+
          ' refused; '+str(counts['skipped'])+' skipped')
    aside = counts.get('set_aside', {})
    if aside.get('count'):
        from datetime import UTC, datetime
        reasons = {'SERVICE_UNAVAILABLE': 'server temporarily unavailable',
                   'UPLOAD_BODY_TIMEOUT': 'too large for this connection',
                   'DEADLINE_EXCEEDED': 'upload timed out', 'TRANSPORT_ERROR': 'connection unavailable',
                   'REQUEST_TOO_LARGE': 'larger than the server allows'}
        retry = counts.get('next_retry')
        when = datetime.fromtimestamp(retry, UTC).isoformat() if retry else 'now'
        print(str(aside['count'])+' upload'+('s' if aside['count'] != 1 else '')+' set aside: '+
              ', '.join(reasons.get(code, code.lower().replace('_', ' '))+' ('+str(n)+')'
                        for code, n in sorted(aside['reasons'].items()))+
              '; largest '+str(aside['largest_bytes'])+' bytes; '+str(aside['max_attempts'])+
              ' attempts; next automatic retry '+when)
    print('Backfill: '+str(row[1])+' admitted; remaining through native ID '+str(row[0])+
          (' (enabled)' if row[2] else ' (not started)'))
    metadata = counts['metadata']
    print('Session metadata: '+str(metadata['scanned'])+'/'+str(metadata['total'])+
          ' scanned; remaining '+str(metadata['remaining'])+'; passes '+str(metadata['passes']))
    print('Legacy phase: '+str(phase or 'none'))
    print('Last error: '+str(saved.get('last_error') or 'none'))
    from .errors import describe
    print('Last recorded cause: '+(describe(saved['last_cause']) if saved.get('last_cause') else 'none'))
    if saved.get('warning'):
        print('Warning: '+saved['warning'])


def save_success(home, value):
    from .errors import BUSY_CODES, status_lock
    with status_lock(home):
        try:
            previous = read_private(root(home)/'status.json')
        except FileNotFoundError:
            previous = {}
        last_cause = previous.get('last_cause')
        if last_cause and last_cause.get('code') in BUSY_CODES:
            last_cause = None  # Discard contention recorded by older releases.
        value.update(last_error=None, last_error_code=None, last_cause=last_cause)
        write_private(root(home)/'status.json', value)


def diagnose(home):
    build = Path(__file__).with_name('build.json')
    release = json.loads(build.read_text())['commit'] if build.exists() else 'development'
    version = re.search(r'^version:\s*"([0-9.]+)"',
                        Path(__file__).with_name('plugin.yaml').read_text(), re.MULTILINE).group(1)
    print('Version: '+version+'; release: source-'+release)
    status(home)
    config = load(home)
    with open_spool(config) as spool:
        for native_id, value in spool._db.execute('SELECT native_id,cause FROM plugin_skipped ORDER BY native_id DESC'):
            from .errors import describe
            print('Skipped native ID '+str(native_id)+': '+describe(json.loads(value)))
        # Older releases may already have admitted an invalid envelope. Identify
        # it without dropping uncertain delivery or rotating any durable ID.
        from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.client.ingest import _wire_record
        from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.collectors.wire import decode_record

        from .errors import cause, describe
        for (payload,) in spool._db.execute('SELECT payload FROM pending ORDER BY seq'):
            native_id = None
            try:
                for item in json.loads(payload)['records']:
                    token = item['message']['native_id']
                    native_id = int(token) if isinstance(token, str) and token.isdecimal() else None
                    decode_record(_wire_record(item))
            except Exception as error:  # noqa: BLE001 -- local validation, never dequeue
                print('Retained queued row: '+describe(cause(error, native_id=native_id)))
    print('Sync probe (one bounded step):', flush=True)
    value = sync(config, one_step=True)
    save_success(home, value)
    print('Sync probe: OK')
    status(home)


def adopt(home, old):
    from .migration import adopt_files, disconnect_mcp, stop_scheduler
    if (root(home)/'credentials.json').exists():
        config = load(home)
        if config.get('adopted_from') != str(old):
            raise RuntimeError('ALREADY_CONFIGURED')
        stop_scheduler(old)
        disconnect_mcp(home)
        print('Adoption complete for device: '+config['device'])
        return
    # Read credentials first; no scheduler is touched on a bad binding/profile.
    config = adopt_files(old)
    if Path(config['source_path']).resolve() != (Path(home)/'state.db').resolve():
        raise RuntimeError('DAEMON_BELONGS_TO_DIFFERENT_HERMES_PROFILE')
    stop_scheduler(old)
    with open_spool(config) as spool:
        initialize(spool, config['source_path'])
        # Existing daemon histories continue automatically, newest undelivered first.
        with spool._transaction():
            spool._db.execute('UPDATE plugin_backfill SET enabled=1')
        write_private(root(home)/'credentials.json', config)
    # Keep retained spool and old config for rollback; never invoke daemon uninstall.
    disconnect_mcp(home)
    print('Adopted device: '+config['device']+'; original identity/queue retained. Start a new Hermes session.')


def _checked_resume_prefix(payload, header, spool, native):
    from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.client.ingest import _wire_record, identity
    from .vendor._chatstone_3f8aa2518a8af41ef8246525df497f3a2bb489d6.collectors.wire import decode_record

    try:
        identity(header['batch_id'])
        prefix = encode_json(header)[:-1]+b',"records":'
        if not isinstance(payload, bytes) or not payload.startswith(prefix):
            raise ValueError
        envelope = decode_json(payload)
        records = envelope.pop('records', None)
        if envelope == header and type(records) is list and len(records) == 1:
            message = decode_record(_wire_record(records[0])).message
            if ((message.source, message.host_id) == (spool.source, spool.host)
                    and native == (json.dumps([message.native_session_id, message.native_id]),)):
                return prefix
    except (ClientError, ValueError):
        pass  # Report a fixed local error, without the decoder's exception context.
    raise ClientError('SPOOL_CORRUPT')


def resume(home):
    """Rearm at most the first refusal in the worker's current delivery window."""
    rearmed = False
    with open_spool(load(home)) as spool, spool._transaction():
        db = spool._db
        assert db is not None
        for batch, payload, receipt in spool.delivery_window():
            if receipt not in ('rejected', 'denied'):
                continue  # Uncertain attempts keep their IDs and delivery positions.
            code, = db.execute('SELECT code FROM pending WHERE batch=?', (batch,)).fetchone()
            if code == 'QUOTA_EXCEEDED':
                # The spool's canonical envelope starts with install_id and batch_id.
                # Replace only that header; keep every record/original byte untouched.
                header = {'install_id': spool.install_id, 'batch_id': batch}
                native = db.execute('SELECT native FROM native_identity WHERE batch=?', (batch,)).fetchone()
                prefix = _checked_resume_prefix(payload, header, spool, native)
                new = str(uuid4())
                header['batch_id'] = new
                body = encode_json(header)[:-1]+b',"records":'+payload[len(prefix):]
                db.execute("UPDATE pending SET batch=?,payload=?,receipt='pending',code=NULL "
                           'WHERE batch=?', (new, body, batch))
                db.execute('UPDATE native_priority SET batch=? WHERE batch=?', (new, batch))
                db.execute('UPDATE native_identity SET batch=? WHERE batch=?', (new, batch))
                db.execute('UPDATE native_blobs SET batch=? WHERE batch=?', (new, batch))
                db.execute('DELETE FROM native_retry WHERE batch=?', (batch,))
                rearmed = True
            break  # Do not bypass a non-quota refusal or reset the entire queue.
    if rearmed:
        print('Queued 1 upload for retry locally. Nothing was sent; check hermes chatstone status.')
    else:
        print('No quota refusal eligible to resume now. Run hermes chatstone status to check the queue.')


def handle(args, home):
    try:
        with lease(home, wait=True):
            if args.action == 'login':
                login(home)
            elif args.action == 'adopt-daemon':
                from .migration import discover
                old = args.daemon_root or discover()
                if old is None:
                    raise RuntimeError('DAEMON_NOT_FOUND')
                adopt(home, old)
            elif args.action == 'logout':
                (root(home)/'credentials.json').unlink(missing_ok=True)
                (root(home)/'enrollment-started.json').unlink(missing_ok=True)
                print('Logged out. Local queue/history and hosted archive retained; revoke keys with operator if needed.')
            elif args.action == 'status':
                status(home)
            elif args.action == 'diagnose':
                diagnose(home)
            elif args.action == 'resume':
                resume(home)
            else:
                config = load(home)
                with open_spool(config) as spool:
                    initialize(spool, config['source_path'])
                    with spool._transaction():
                        spool._db.execute('UPDATE plugin_backfill SET enabled=1')
                    retry_skipped(spool, config['source_path'])
                while True:
                    result = sync(config)
                    save_success(home, result)
                    progress = result['backfill']
                    print('Backfill: '+str(progress['admitted'])+' admitted; remaining through ID '+
                        str(progress['remaining_through_id'])+'; pending '+str(result['pending']), flush=True)
                    if not result.get('active_pending', result['pending']) and result.get('next_retry'):
                        time.sleep(min(1, max(.1, result['next_retry']-time.time())))
                    if (not progress['remaining_through_id'] and not result['pending']
                            and not result['metadata']['remaining']
                            and progress.get('legacy_phase') in (None, 'RETIRED', 'FAILED', 'EXPIRED')):
                        break
    except KeyboardInterrupt:
        if args.action == 'resume':
            print('Resume interrupted. Run hermes chatstone status to check the local queue.')
        else:
            print('Paused; durable queue/position retained. Rerun backfill to resume.')
        return 130
    except Exception as error:  # noqa: BLE001 -- no secret exception text
        from .errors import BUSY_CODES, cause, describe, guidance, save_failure
        code = getattr(error, 'code', None)
        if code in BUSY_CODES:
            if args.action == 'resume':
                print('Chatstone: '+code+'. Queue busy; rerun hermes chatstone resume shortly.')
                return 1
            return 0  # An existing sync owner will keep draining the live tail.
        value = cause(error)
        if args.action == 'resume':
            print('Chatstone: '+describe(value))
            print('Resume could not be confirmed. Check hermes chatstone status; do not delete the queue.')
            return 1
        try:
            save_failure(home, error)
        except Exception as saving_error:  # noqa: BLE001 -- content-free fallback
            print('Chatstone status write: '+describe(cause(saving_error)))
        print('Chatstone: '+describe(value))
        print(guidance(value.get('code')))
        return 1
    return 0
