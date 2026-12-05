"""Read encrypted local backups through Supervisor without an SSD queue copy."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import stat

from .ha import require
from .protocol import validate_record
from .range_reader import RangeReader
from .runtime import SourceFiles, stamp
from .storage import _verify_manifest


class NativeSourceFiles(SourceFiles):
    def __init__(self, journal, backup, api, transport, pipeline, reserve):
        self.j, self.backup, self.api = journal, Path(backup), api
        self.transport, self.pipeline, self.reserve = transport, pipeline, reserve

    def preflight(self, maximum):
        require(type(maximum) is int and maximum > 0 and
                shutil.disk_usage(self.backup).free >= maximum + self.reserve, 'source_full')

    @contextmanager
    def _pinned(self, metadata):
        paths = self._originals(metadata)
        require(len(paths) == 1, 'local_original_unavailable')
        path = paths[0]
        flags = getattr(os, 'O_PATH', os.O_RDONLY) | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            generation = stamp(info)
            require(stat.S_ISREG(info.st_mode) and info.st_size == metadata['bytes'], 'local_changed')
            def check():
                require(stamp(os.fstat(fd)) == generation and stamp(path.lstat()) == generation
                        and self._originals(metadata) == paths, 'local_changed')
            check()
            reader = RangeReader(metadata['bytes'],
                lambda start, size: self.api.download_range(metadata['slug'], start, size, metadata['bytes']),
                check)
            yield reader, check, (path, generation)
            check()
        finally:
            os.close(fd)

    def _hash(self, metadata, check):
        digest, remaining = hashlib.sha256(), metadata['bytes']
        with self.api.download(metadata['slug']) as stream:
            while remaining:
                check()
                block = stream.read(min(1024**2, remaining))
                require(type(block) is bytes and 0 < len(block) <= remaining, 'download_incomplete')
                digest.update(block)
                remaining -= len(block)
            require(not stream.read(1), 'download_size_changed')
        check()
        return digest.hexdigest()

    def snapshot(self, metadata, pending):
        with self._pinned(metadata) as (reader, check, original):
            record = dict(metadata, sha256=self._hash(metadata, check))
            validate_record(record)
            _verify_manifest(reader, record)
            check()
            # Preserve the legacy journal shape. These are an original-inode
            # witness and a logical job marker, never a path to an SSD copy.
            pending['work_name'] = secrets.token_hex(16) + '.part'
            pending['work_id'] = original[1][:2]
            return record

    @contextmanager
    def reader(self, record):
        validate_record(record)
        with self._pinned(record) as (reader, check, _):
            require(self._hash(record, check) == record['sha256'], 'local_changed')
            _verify_manifest(reader, record)
            reader.seek(0)
            yield reader
            check()

    def check_original(self, record):
        with self._pinned(record) as (reader, check, original):
            require(self._hash(record, check) == record['sha256'], 'local_changed')
            _verify_manifest(reader, record)
            check()
            return original

    def publish(self, record, pending):
        self.enable(record)

    def enable(self, record):
        self.pipeline.select(record, self.reader)
        self.transport.allow(record)

    def withdraw(self, record, pending):
        self.pipeline.withdraw(record)

    def cleanup(self, record, pending):
        self.transport.pause()
        self.pipeline.clear(record)
