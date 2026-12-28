"""Capture explicit Hermes originals, never discover arbitrary nearby files.

``uploader.upload_blob(kind='attachments', data=bytes)`` is optional and bound
by the caller to its authenticated installation. Returned paths/bytes are private;
log only counts/status, types, sizes and hash-equality, not Capture reprs.
"""
import hashlib
import json
import mimetypes
import os
import re
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from urllib.parse import unquote, urlsplit

from chatstone.collectors.contracts import Attachment, Part
from chatstone.collectors.normalization import canonical
from chatstone.collectors.policy import SourceDenied, checked_path, open_explicit

from . import attachment_budget, ingest

CAP = 25_000_000
# Mirror Hermes gateway/platforms/base.py: only extend a bare path past spaces
# when it ends in a deliverable extension. Keep the single-token fallback last.
_MEDIA_EXTS = (
    'png|jpg|jpeg|gif|webp|bmp|tiff|svg|mp4|mov|avi|mkv|webm|3gp|'
    'mp3|m2a|wav|ogg|opus|m4a|flac|pdf|docx|doc|odt|rtf|txt|md|epub|'
    'xlsx|xls|ods|csv|tsv|json|xml|yaml|yml|kmz|kml|geojson|gpx|pptx|ppt|odp|key|'
    'zip|tar|gz|tgz|bz2|xz|7z|rar|apk|ipa|html|htm'
)
_MEDIA = re.compile(
    r'''(?im)^[ \t]*([`"'*_]{0,3})MEDIA:[ \t]*'''
    r'''(?:([`"'])([^\r\n]+?)\2|'''
    rf'''((?:~/|/|[a-z]:[/\\])[^\r\n`<>]+?\.(?:{_MEDIA_EXTS})'''
    r'''(?=(?:\\[nrt])*(?:[\s`"'*_,;:)\]}\[（）〈〉《》：，。；！？、“”‘’【】]|MEDIA:|\.(?:\s|$)|$))'''
    r'''|[^\s`<>]+))'''
)
_SAVED = re.compile(r'(?:also saved at:|[Ii]t is saved at:)\s*(.+?)(?:\]|\. (?:Its |Read |If |To ))')
_INBOUND = re.compile(r'\[User sent (?:an image|audio|a video|a file):\s*([^\]\n]+)\]')


@dataclass(frozen=True, repr=False)
class Capture:
    reference: str
    status: str
    size: int | None = None
    sha256: str | None = None
    content_type: str | None = None
    data: bytes | None = None


def _references(message):
    if message.get('role') not in ('user', 'assistant'):
        return ()
    content = message.get('content') or ''
    refs = []
    def visit(value):
        if isinstance(value, str):
            if value.startswith('\x00json:'):
                try:
                    visit(json.loads(value[6:]))
                except (ValueError, RecursionError):
                    pass
                return
            refs.extend(quoted or bare.removesuffix(markers)
                        for markers, _, quoted, bare in _MEDIA.findall(value))
            refs.extend(_SAVED.findall(value))
            refs.extend(_INBOUND.findall(value))
            if value.startswith(('[', '{')):
                try:
                    visit(json.loads(value))
                except (ValueError, RecursionError):
                    pass
        elif isinstance(value, list):
            for item in value[:100]:
                visit(item)
        elif isinstance(value, dict):
            if value.get('type') == 'image_url':
                image = value.get('image_url', {})
                if (isinstance(image, dict) and isinstance(image.get('url'), str)
                        and not image['url'].startswith('data:')):
                    refs.append(image['url'])
            if isinstance(value.get('text'), str):
                visit(value['text'])
    visit(content)
    visit(message.get('api_content'))
    return tuple(dict.fromkeys(refs))[:100]


def _inspect(home, reference):
    if reference.startswith('file://'):
        try:
            url = urlsplit(reference)
        except ValueError:
            return Capture(reference, 'unsupported')
        if url.netloc not in ('', 'localhost'):
            return Capture(reference, 'unsupported')
        reference = unquote(url.path)
    elif '://' in reference or reference.startswith('data:'):
        # Inline binary is extracted by collectors.binary, never fetched here.
        return Capture(reference, 'unsupported')
    if reference.startswith('~/'):
        reference = str(home.parent / reference[2:])
    path = Path(reference)
    if not path.is_absolute():
        path = home / path
    try:
        checked_path(path)
        path.relative_to(home.parent)
        if any(p in {'.ssh', '.aws', '.gnupg', 'Keychains'} for p in path.parts):
            raise SourceDenied('SOURCE_CREDENTIAL_NAME')
        if path.is_relative_to(home) and not any(path.is_relative_to(home / d) for d in (
                'cache', 'image_cache', 'audio_cache', 'document_cache', 'video_cache', 'screenshots')):
            raise SourceDenied('SOURCE_NOT_ALLOWLISTED')
        with open_explicit(path) as stream:
            size = os.fstat(stream.fileno()).st_size
            mime = mimetypes.guess_type(path.name)[0] or 'application/octet-stream'
            if size > CAP:
                return Capture(reference, 'oversize', size, content_type=mime)
        return Capture(reference, 'candidate', size, content_type=mime)
    except FileNotFoundError:
        return Capture(reference, 'missing')
    except (SourceDenied, PermissionError, ValueError, OSError):
        return Capture(reference, 'denied')


def capture_attachments(hermes_home, message, uploader=None, *, parsed_record=None):
    home = checked_path(Path(hermes_home))
    captures = [_inspect(home, ref) for ref in _references(message)]
    if message.get('role') in ('user', 'assistant'):
        from chatstone.collectors.binary import extract_content
        from chatstone.collectors.contracts import ParseLimits
        seen_inline = set()
        for field in ('content', 'api_content'):
            text = message.get(field)
            if isinstance(text, (list, dict)):
                text = json.dumps(text)
            if not isinstance(text, str):
                continue
            for item in extract_content(text, limits=ParseLimits()).attachments:
                if item.sha256 not in seen_inline:
                    captures.append(Capture('inline:' + item.sha256,
                        'oversize' if item.oversize else 'ready', item.size,
                        item.sha256, item.content_type, item.data))
                    seen_inline.add(item.sha256)
    indexes = [i for i, item in enumerate(captures) if item.status == 'candidate']
    if indexes:
        files = [(home / item.reference, item.size, item.content_type)
                 for item in captures if item.status == 'candidate']

        def render(selected):
            result = captures.copy()
            for i, original in zip(indexes, selected, strict=True):
                if original is None:
                    result[i] = replace(captures[i], status='unsupported')
                elif original.oversize:
                    result[i] = replace(captures[i], status='oversize')
                else:
                    result[i] = replace(captures[i], status='ready', sha256=original.sha256,
                                        data=original.data)
            return result

        def preview(selected):
            items = render(selected)
            if parsed_record is not None:
                return attachment_budget.fits(_enrich(parsed_record, items))
            # Standalone capture has no envelope. Reserve its maximum metadata.
            sizes = {item.sha256: item.size for item in items if item.status == 'ready'}
            return (sum(4 * ((size+2)//3) for size in sizes.values())
                    <= ingest.MAX_SPOOL_JSON_BYTES - ingest.MAX_INGEST_JSON_BYTES)

        inline = [item for item in captures if item.status == 'ready']
        captures = render(attachment_budget.capture_files(files, preview, existing=inline))
    captures = tuple(captures)
    if uploader is not None:
        uploaded = set()
        for item in captures:
            if item.status == 'ready' and item.sha256 not in uploaded:
                uploader.upload_blob(kind='attachments', data=item.data)
                uploaded.add(item.sha256)
    return captures


def enrich_record(hermes_home, parsed_record):
    message = parsed_record.message
    try:
        native = json.loads(parsed_record.raw_record)
    except (ValueError, TypeError):
        native = {}
    if not isinstance(native, dict):
        native = {}
    captures = capture_attachments(hermes_home, {**native, 'role': message.role,
        'content': native.get('content', message.content)}, parsed_record=parsed_record)
    if not captures:
        return parsed_record
    result = _enrich(parsed_record, captures)
    # Even the markers may exceed the metadata boundary for near-limit text.
    # Preserve the original record rather than lose it to optional enrichment.
    return result if attachment_budget.fits(result) else parsed_record


def _enrich(parsed_record, captures):
    message = parsed_record.message
    parts, attachments = list(message.parts), {a.sha256: a for a in parsed_record.attachments}
    warnings = list(message.warnings)
    for item in captures:
        if item.sha256 is not None and item.sha256 in attachments:
            continue
        if item.status == 'ready':
            parts.append(Part(kind='attachment', name=Path(item.reference).name,
                              sha256=item.sha256, size=item.size, content_type=item.content_type))
            attachments[item.sha256] = Attachment(item.sha256, item.size, item.content_type,
                                                   item.data, False)
        else:
            parts.append(Part(kind='oversize' if item.status == 'oversize' else 'invalid',
                              name='attachment_' + item.status, size=item.size,
                              content_type=item.content_type))
            warnings.append('ATTACHMENT_' + item.status.upper())
    semantic = canonical({'native_role': message.native_role, 'content': message.content,
                          'parts': [asdict(p) for p in parts]})
    return replace(parsed_record, attachments=tuple(attachments.values()), message=replace(
        message, parts=tuple(parts), warnings=tuple(dict.fromkeys(warnings)),
        content_hash=hashlib.sha256(semantic).hexdigest()))
