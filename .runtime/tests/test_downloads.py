from contextlib import contextmanager
import io,unittest
from unittest.mock import Mock
from guardlib.downloads import Downloads,byte_range

class DownloadTests(unittest.TestCase):
    def test_ranges_are_exact_and_no_multiple_or_outside_ranges(self):
        self.assertEqual(byte_range('bytes=3-',10),(3,9,206))
        self.assertEqual(byte_range('bytes=3-5',10),(3,5,206))
        self.assertEqual(byte_range('bytes=3-',10,'old','new'),(0,9,200))
        for value in ('bytes=-3','bytes=10-','bytes=4-2','bytes=0-10','bytes=1-2,4-5'):
            with self.assertRaises(ValueError):byte_range(value,10)

    def test_download_is_admin_bound_expires_and_rejects_changed_archive(self):
        now=[1000];tickets=Downloads(clock=lambda:now[0]);closed=[];check=Mock()
        @contextmanager
        def opened(record):
            try:yield io.BytesIO(b'0123456789'),check
            finally:closed.append(True)
        store=Mock(open_verified=opened);record=dict(bytes=10,sha256='a'*64,slug='0123abcd')
        tickets.prepare('a'*32,store,record,lambda:None);token=tickets.link('a'*32).split('/')[1]
        with self.assertRaises(ValueError):tickets.link('b'*32)
        with self.assertRaises(ValueError):
            with tickets.open('b'*32,token):pass
        with tickets.open('a'*32,token,'bytes=3-5') as item:
            self.assertEqual(item['stream'].read(3),b'345')
            with self.assertRaises(ValueError):tickets.prepare('a'*32,store,record,lambda:None)
        check.side_effect=ValueError('synthetic changed')
        with self.assertRaises(ValueError):
            with tickets.open('a'*32,token):pass
        now[0]=1900;tickets.expire();self.assertEqual(closed,[True])
        with self.assertRaises(ValueError):tickets.link('a'*32)

