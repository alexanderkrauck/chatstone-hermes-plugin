"""Budget explicit local originals before reading their bytes."""
import hashlib
import os
from dataclasses import replace

from chatstone.collectors.contracts import Attachment
from chatstone.collectors.policy import SourceDenied, open_explicit

from . import ingest
from .transport import ClientError


def _encoded(size):
    return 4 * ((size + 2) // 3)


def fits(record):
    """Measure the real one-record envelope without allocating base64 copies.

    This includes raw_record_base64, existing inline originals, escaped text,
    part names, warnings and both UUIDs. Each quoted base64 replaces JSON null.
    """
    if len(record.attachments) > 100 or len(record.message.parts) > 1000:
        return False
    growth = sum(_encoded(a.size) - 2 for a in record.attachments if not a.oversize)
    if growth > ingest.MAX_SPOOL_JSON_BYTES:
        return False
    metadata = replace(record, attachments=tuple(replace(a, data=None) for a in record.attachments))
    value = ingest.encode_record(metadata)
    envelope = {'install_id': '0'*36, 'batch_id': '0'*36, 'records': [ingest._wire_record(value)]}
    try:
        size = len(ingest.encode_ingest_json(envelope))
    except ClientError as error:
        if error.code != 'REQUEST_TOO_LARGE':
            raise
        return False
    return size + growth <= ingest.MAX_SPOOL_JSON_BYTES


def _read(path, item, *, aliases=None):
    with open_explicit(path) as stream:
        before = os.fstat(stream.fileno())
        if before.st_size != item.size:
            raise SourceDenied('SOURCE_CHANGED')
        if aliases is None:
            data = stream.read(item.size)
        else:
            # A second path to identical bytes used to cost zero. If no new
            # payload fits, compare only against equal-size originals, without
            # allocating another file. Stop at the first differing block.
            for offset in range(0, item.size, 65536):
                chunk = stream.read(min(item.size-offset, 65536))
                aliases = [a for a in aliases if memoryview(a.data)[offset:offset+65536] == chunk]
                if not aliases:
                    return replace(item, oversize=True)
            data = aliases[0].data
        after = os.fstat(stream.fileno())
        if (len(data) != item.size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns or after.st_size != item.size):
            raise SourceDenied('SOURCE_CHANGED')
    return replace(item, sha256=hashlib.sha256(data).hexdigest(), data=data)


def capture_files(files, preview, *, existing=()):
    """Preview the old layout first so a fitting record never changes.

    Otherwise reserve markers for all remaining files. A rejected file costs
    no payload and doesn't prevent a smaller one later in the message.
    """
    candidates = [Attachment(f'pending:{i:056d}', size, mime, None, False)
                  for i, (_, size, mime) in enumerate(files)]
    selected = candidates.copy()
    all_fit = preview(selected)
    if not all_fit:
        selected = [replace(a, oversize=True) for a in candidates]
    originals = {a.sha256: a for a in existing if a.data is not None}
    compatible = True
    for i, (path, _, _) in enumerate(files):
        selected[i] = candidates[i]
        aliases = None
        if not all_fit and not preview(selected):
            aliases = [a for a in originals.values() if a.size == candidates[i].size]
            if not compatible or not aliases:
                selected[i] = replace(candidates[i], oversize=True)
                compatible = False
                continue
        try:
            item = _read(path, candidates[i], aliases=aliases)
        except (SourceDenied, OSError):
            selected[i] = None
            continue
        if item.oversize:
            compatible = False
            selected[i] = item
        else:
            original = originals.setdefault(item.sha256, item)
            selected[i] = replace(item, data=original.data)
    return selected
