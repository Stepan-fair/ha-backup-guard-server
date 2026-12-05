import threading,time,unittest
from guardlib.scheduling import FairGate
from guardlib.ha import GuardError

class SchedulingTests(unittest.TestCase):
    def test_fifo_no_starvation_and_final_proof_does_not_wait(self):
        gate=FairGate(1);order=[];threads=[]
        with gate.enter():
            for n in range(3):
                t=threading.Thread(target=lambda n=n:self.work(gate,order,n));t.start();threads.append(t)
                deadline=time.monotonic()+2
                while len(gate.queue)!=n+1 and time.monotonic()<deadline:time.sleep(.001)
                self.assertEqual(len(gate.queue),n+1)
            with self.assertRaises(GuardError):
                with gate.enter(blocking=False):pass
        for t in threads:t.join(2);self.assertFalse(t.is_alive())
        self.assertEqual(order,[0,1,2])
    def work(self,gate,order,n):
        with gate.enter():order.append(n)
    def test_exception_releases_capacity(self):
        gate=FairGate(1)
        with self.assertRaises(RuntimeError):
            with gate.enter():raise RuntimeError('synthetic')
        with gate.enter(blocking=False):self.assertEqual(gate.active,1)

