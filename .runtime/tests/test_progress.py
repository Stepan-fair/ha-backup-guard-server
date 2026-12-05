from types import SimpleNamespace
import threading,unittest
from guardlib.orchestration import NativeRuntime

class ProgressTests(unittest.TestCase):
    def test_progress_reports_only_confirmed_bytes_and_is_not_an_authorization(self):
        r=NativeRuntime(threading.Event())
        sender=SimpleNamespace(record={'bytes':2500},index=2,chunk_bytes=1024)
        lock=threading.Lock();r.peers['test']={'pump':SimpleNamespace(lock=lock,sender=sender)}
        self.assertEqual(r.progress('test'),{'confirmed_bytes':2048,'total_bytes':2500})
        lock.acquire()
        try:self.assertIsNone(r.progress('test'))
        finally:lock.release()
        sender.index=3;self.assertEqual(r.progress('test')['confirmed_bytes'],2500)
        sender.record=None;self.assertIsNone(r.progress('test'))
