import io
import unittest
from unittest.mock import Mock,patch

from guardlib.ha import LocalAPI,GuardError
from guardlib.range_reader import RangeReader


class RangeTests(unittest.TestCase):
    def test_failed_fetch_does_not_relabel_previous_cached_bytes(self):
        data=b'A'*65536+b'B'*65536
        fail=True
        def fetch(start,size):
            nonlocal fail
            if start==65536 and fail:
                fail=False
                raise OSError('synthetic interrupted range')
            return data[start:start+size]
        reader=RangeReader(len(data),fetch,lambda:None)
        self.assertEqual(reader.read(1),b'A')
        reader.seek(65536)
        with self.assertRaises(OSError):reader.read(1)
        self.assertEqual(reader.read(1),b'B')

    def test_exact_authenticated_partial_response_only(self):
        response=Mock(status=206)
        response.getheader.side_effect=lambda name: {'Content-Range':'bytes 4-7/16','Content-Length':'4'}.get(name)
        response.read.return_value=b'4567'
        connection=Mock();connection.getresponse.return_value=response
        with patch('guardlib.ha.http.client.HTTPConnection',return_value=connection):
            data=LocalAPI('synthetic-token').download_range('a1234567',4,4,16)
        self.assertEqual(data,b'4567')
        args,kw=connection.request.call_args
        self.assertEqual(args[:2],('GET','/backups/a1234567/download?location=.local'))
        self.assertEqual(kw['headers']['Range'],'bytes=4-7')
        self.assertEqual(kw['headers']['Authorization'],'Bearer synthetic-token')
        connection.close.assert_called_once()
        for status in (200,302,404):
            response.status=status
            with patch('guardlib.ha.http.client.HTTPConnection',return_value=connection):
                with self.assertRaises(GuardError):LocalAPI('synthetic-token').download_range('a1234567',4,4,16)

    def test_wrong_range_total_encoding_and_length_rejected(self):
        connection=Mock();response=Mock(status=206);connection.getresponse.return_value=response
        defaults={'Content-Range':'bytes 4-7/16','Content-Length':'4'}
        response.read.return_value=b'4567'
        for field,value in [('Content-Range','bytes 4-7/17'),('Content-Length','5'),('Content-Encoding','gzip')]:
            headers=dict(defaults,**{field:value});response.getheader.side_effect=headers.get
            with patch('guardlib.ha.http.client.HTTPConnection',return_value=connection):
                with self.assertRaises(GuardError):LocalAPI('synthetic-token').download_range('a1234567',4,4,16)

    def test_bounds_checked_before_network(self):
        with patch('guardlib.ha.http.client.HTTPConnection') as connection:
            for start,size,total in ((-1,4,16),(True,4,16),(0,0,16),(14,4,16),(0,9*1024**2,10*1024**2)):
                with self.assertRaises(GuardError):LocalAPI('synthetic-token').download_range('a1234567',start,size,total)
            connection.assert_not_called()

    def test_seek_cache_and_generation_checked_for_every_read(self):
        data=bytes(range(256))*1024
        calls=[]
        generation=[1]
        def check():
            if generation[0]!=1:raise ValueError('changed')
        def read(start,size):
            calls.append((start,size));return data[start:start+size]
        reader=RangeReader(len(data),read,check)
        self.assertEqual(reader.read(512),data[:512])
        self.assertEqual(reader.tell(),512)
        reader.seek(128)
        self.assertEqual(reader.read(32),data[128:160])
        self.assertEqual(len(calls),1)
        reader.seek(len(data)-2)
        self.assertEqual(reader.read(5),data[-2:])
        self.assertEqual(reader.read(5),b'')
        generation[0]=2
        with self.assertRaises(ValueError):reader.read(1)
        with self.assertRaises(ValueError):reader.seek(-1)
