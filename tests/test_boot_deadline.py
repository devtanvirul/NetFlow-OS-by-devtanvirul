"""Offline deadline/identity checks only."""
import pathlib,sys,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent/'native-openwrt'))
from boot_deadline import BootDeadline,BootDeadlineExpired,same_warm_process
class BootGate(unittest.TestCase):
    def test_shared_deadline(self):
        now=[100.]
        d=BootDeadline(100.,lambda:now[0])
        self.assertEqual(d.remaining(),240.)
        now[0]=330.
        self.assertEqual(d.remaining(10),10.)
        now[0]=339.
        self.assertEqual(d.remaining(10),1.)
        now[0]=340.
        with self.assertRaises(BootDeadlineExpired):d.remaining()
    def test_invalid_clock(self):
        now=[11.]
        d=BootDeadline(10.,lambda:now[0])
        self.assertEqual(d.remaining(),239.)
        now[0]=10.
        with self.assertRaises(BootDeadlineExpired):d.remaining()
        with self.assertRaises(BootDeadlineExpired):BootDeadline(float('nan'))
    def test_warm_identity(self):
        a='11111111-1111-1111-1111-111111111111'
        b='22222222-2222-2222-2222-222222222222'
        self.assertTrue(same_warm_process(5,5,True,a,b))
        for args in [(5,6,True,a,b),(5,5,False,a,b),(5,5,True,a,a),(5,5,True,a,'bad'),(1,1,True,a,b)]:
            self.assertFalse(same_warm_process(*args))
if __name__=='__main__':unittest.main()
