"""One-way size increase signed by an existing peer. Never changes retention."""
from .pairing import validate_pair
from .protocol import open_message


def raised(pair, role, size):
    validate_pair(pair,role)
    if type(size) is not int or size < pair['max_backup_bytes'] or size % 10**9:
        raise ValueError('Invalid size increase')
    candidate=dict(pair,max_backup_bytes=size)
    validate_pair(candidate,role)
    return candidate


def issue(signer,pair,size,now):
    raised(pair,'server',size)
    if signer.public_key!=pair['local_public_key'] or type(now) is not int:
        raise ValueError('Invalid signing context')
    return signer.seal(dict(kind='backup_size_v1',binding=pair['binding'],
                            client=pair['peer_public_key'],issued=now,maximum=size)).decode()


def apply(pair,code,now):
    if type(code) is not str or len(code)>8192 or type(now) is not int:
        raise ValueError('Invalid limit code')
    body=open_message(code.strip().encode(),pair['peer_public_key'])
    if (body.keys()!={'kind','binding','client','issued','maximum'}
            or body['kind']!='backup_size_v1' or body['binding']!=pair['binding']
            or body['client']!=pair['local_public_key'] or type(body['issued']) is not int
            or not 0<=now-body['issued']<900):
        raise ValueError('Expired or mismatched limit code')
    return raised(pair,'client',body['maximum'])
