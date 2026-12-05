"""Signed fixed-slot messages, scoped to one admitted archive and live lease."""
import re
import secrets

from .chunks import CHUNK_BYTES, chunk_digest
from .protocol import open_message, validate_record
from .service import SCOPE


_GRANT = {'receiver_boot', 'session', 'fence'}
_FIELDS = SCOPE | _GRANT | {'version', 'kind', 'record_sha256', 'archive_bytes', 'index',
                            'bytes', 'sha256', 'nonce', 'chunk_bytes'}


def _hex(value, length):
    return type(value) is str and re.fullmatch('[a-f0-9]{%d}' % length, value) is not None


def _shape(body, binding, record, chunk_bytes):
    validate_record(record)
    if (type(chunk_bytes) is not int or not 4096 <= chunk_bytes <= CHUNK_BYTES
            or type(body) is not dict or body.keys() != _FIELDS
            or type(binding) is not dict or binding.keys() != SCOPE
            or any(body[key] != binding[key] for key in SCOPE)
            or binding['source_instance'] != record['instance_sha256']
            or body['kind'] != 'chunk' or type(body['version']) is not int or body['version'] != 1
            or body['record_sha256'] != record['sha256']
            or type(body['archive_bytes']) is not int or body['archive_bytes'] != record['bytes']
            or type(body['chunk_bytes']) is not int or body['chunk_bytes'] != chunk_bytes
            or type(body['index']) is not int or not 0 <= body['index'] < (record['bytes'] + chunk_bytes - 1) // chunk_bytes
            or type(body['bytes']) is not int
            or body['bytes'] != min(chunk_bytes, record['bytes'] - body['index'] * chunk_bytes)
            or not _hex(body['nonce'], 32) or not _hex(body['sha256'], 64)
            or not _hex(body['receiver_boot'], 32) or not _hex(body['session'], 32)
            or type(body['fence']) is not int or not 0 < body['fence'] < 2**63):
        raise ValueError('Invalid chunk scope, lease or identity')
    return body


def make_chunk(signer, binding, grant, record, index, payload, *, chunk_bytes=CHUNK_BYTES):
    if type(grant) is not dict or grant.keys() != _GRANT:
        raise ValueError('Invalid chunk lease')
    body = dict(binding, **grant, version=1, kind='chunk', record_sha256=record['sha256'],
                archive_bytes=record['bytes'], index=index, bytes=len(payload), sha256=chunk_digest(payload),
                nonce=secrets.token_hex(16), chunk_bytes=chunk_bytes)
    return signer.seal(_shape(body, binding, record, chunk_bytes))


def read_chunk(raw, public_key, binding, record, *, chunk_bytes=CHUNK_BYTES):
    return _shape(open_message(raw, public_key), binding, record, chunk_bytes)


def _next(request, next_index):
    if (type(next_index) is not int or not request['index'] < next_index
            <= (request['archive_bytes'] + request['chunk_bytes'] - 1) // request['chunk_bytes']):
        raise ValueError('Invalid chunk receipt position')


def make_receipt(signer, verified_request, next_index):
    _next(verified_request, next_index)
    return signer.seal(dict(verified_request, kind='chunk_ack', next_index=next_index))


def read_receipt(raw, public_key, request, record):
    _shape(request, {key: request[key] for key in SCOPE}, record, request['chunk_bytes'])
    body = open_message(raw, public_key)
    if (type(body) is not dict or body.keys() != _FIELDS | {'next_index'}
            or body['kind'] != 'chunk_ack'
            or any(type(body[key]) is not type(request[key]) or body[key] != request[key]
                   for key in _FIELDS - {'kind'})):
        raise ValueError('Chunk receipt does not match the outstanding request')
    _next(request, body['next_index'])
    return body['next_index']
