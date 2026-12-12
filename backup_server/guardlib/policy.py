"""User-selected schedule; one attempt per local day, no catch-up backlog."""
from datetime import datetime,timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULT_POLICY=dict(timezone='UTC',hour=5,minute=0,keep_local=2,
    max_backup_bytes=32*10**9,source_reserve_bytes=3*10**9,
    enable_creation=False,enable_pruning=False,hold=False)


def validate_policy(value):
    if type(value) is not dict or value.keys()!=DEFAULT_POLICY.keys():raise ValueError('Invalid policy fields')
    if value['hold'] and value['enable_pruning']:raise ValueError('Append-only mode forbids pruning')
    for key in ('enable_creation','enable_pruning','hold'):
        if type(value[key]) is not bool:raise ValueError('Invalid policy switch')
    for key,low,high in [('hour',0,23),('minute',0,59),('keep_local',1,3),
                         ('max_backup_bytes',1024**2,10**15),('source_reserve_bytes',1024**2,10**15)]:
        if type(value[key]) is not int or not low<=value[key]<=high:raise ValueError('Invalid policy value')
    name=value['timezone']
    if type(name) is not str or len(name)>64 or name.startswith(('/', '.')):raise ValueError('Invalid timezone')
    try:zone(name)
    except (ValueError,ZoneInfoNotFoundError):raise ValueError('Unknown timezone') from None
    return dict(value)


def zone(name):return timezone.utc if name=='UTC' else ZoneInfo(name)


def local_time(wall,policy):return datetime.fromtimestamp(wall,zone(policy['timezone']))


def due(wall,last_day,policy,*,manual=False):
    now=local_time(wall,policy)
    return (policy['enable_creation'] and now.date().isoformat()!=last_day
            and (manual or (now.hour,now.minute)>=(policy['hour'],policy['minute'])))
