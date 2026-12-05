from datetime import datetime
import unittest
from guardlib.policy import DEFAULT_POLICY,validate_policy,due

class PolicyTests(unittest.TestCase):
    def test_schedule_and_dst_never_create_two_on_same_calendar_day(self):
        p=validate_policy(dict(DEFAULT_POLICY,timezone='UTC',enable_creation=True,hour=5,minute=30))
        def wall(s):return datetime.fromisoformat(s).timestamp()
        self.assertFalse(due(wall('2026-02-02T05:29:00+00:00'),'2026-02-01',p))
        self.assertTrue(due(wall('2026-02-02T05:30:00+00:00'),'2026-02-01',p))
        self.assertFalse(due(wall('2026-02-02T10:00:00+00:00'),'2026-02-02',p,manual=True))
        self.assertTrue(due(wall('2026-02-02T10:00:00+00:00'),'2026-01-01',p))
    def test_invalid_fields_and_timezone_cannot_change_policy(self):
        for change in ({'keep_local':0},{'keep_local':True},{'hour':24},{'timezone':'/etc/passwd'},
                       {'enable_pruning':1},{'shell':'x'}):
            with self.assertRaises(ValueError):validate_policy(dict(DEFAULT_POLICY,**change))
