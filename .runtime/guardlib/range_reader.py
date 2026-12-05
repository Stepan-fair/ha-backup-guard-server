"""Bounded seekable view over exact, authenticated local backup ranges."""
from .chunks import CHUNK_BYTES


class RangeReader:
    def __init__(self, total, fetch, check):
        if type(total) is not int or not 0 < total < 2**63:
            raise ValueError('Invalid range source size')
        self.total, self.fetch, self.check = total, fetch, check
        self.position, self.cache_start, self.cache = 0, 0, b''

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        if type(offset) is not int or type(whence) is not int or whence not in (0, 1, 2):
            raise ValueError('Invalid range seek')
        position = offset + (self.position if whence == 1 else self.total if whence == 2 else 0)
        if not 0 <= position <= self.total:
            raise ValueError('Range seek outside source')
        self.check()
        self.position = position
        return position

    def read(self, size):
        if type(size) is not int or not 0 <= size <= CHUNK_BYTES:
            raise ValueError('Range read exceeds memory bound')
        self.check()
        size = min(size, self.total - self.position)
        if not size:
            return b''
        if not self.cache_start <= self.position <= self.position + size <= self.cache_start + len(self.cache):
            length = min(self.total - self.position, max(size, 64 * 1024))
            data = self.fetch(self.position, length)
            if type(data) is not bytes or len(data) != length:
                raise ValueError('Range source returned wrong length')
            self.check()
            self.cache_start, self.cache = self.position, data
        start = self.position - self.cache_start
        result = self.cache[start:start + size]
        self.position += size
        self.check()
        return result
