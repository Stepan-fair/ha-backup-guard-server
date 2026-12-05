import copy
import hashlib
import unittest

from guardlib import ha


NAME = "Backup Guard " + "a" * 32
SLUG = "abcd1234"
DATE = "2026-01-01T05:00:01+00:00"
INSTANCE = hashlib.sha256(b"example-instance").hexdigest()
PARAMS = dict(agent_ids=["hassio.local"], include_all_addons=True, include_database=True,
              include_folders=["ssl"], password="example-only")
CONFIG = dict(automatic_backups_configured=True, create_backup=PARAMS,
              agents={"hassio.local": {"protected": True, "retention": None}},
              schedule={"recurrence": "never"}, retention={"copies": None, "days": None})
META = dict(slug=SLUG, name=NAME, date=DATE, type="partial", size_bytes=10240,
            location_attributes={".local": {"size_bytes": 10240, "protected": True}},
            addons=[{"slug": "example"}], folders=["ssl"], homeassistant="2026.1",
            homeassistant_exclude_database=False, extra={"instance_id": "example-instance"})
CORE = dict(backup_id=SLUG, name=NAME, homeassistant_included=True, database_included=True,
            addons=[{"slug": "example"}], folders=["ssl"], date=DATE,
            extra_metadata=META["extra"])
JOB = dict(name=NAME, started="2026-01-01T05:00:00+00:00", components=["example", "homeassistant", "ssl"],
           instance_sha256=INSTANCE)


class AdapterTests(unittest.TestCase):
    def test_explicit_reconciliation_requires_current_nonce_complete_job_and_current_key(self):
        job=dict(JOB,key_sha256=hashlib.sha256(b'example-only').hexdigest());job.pop('instance_sha256')
        enrolled=self.api.reconcile_enrollment(job)
        self.assertEqual(enrolled['instance_sha256'],INSTANCE)
        self.assertEqual(enrolled['job_id'],self.tree['uuid'])
        self.assertFalse(any(c[0]=='backup/generate' for c in self.calls))
        for field,value in (('done',False),('errors',['synthetic failure']),('reference','deadbeef')):
            before=self.tree.copy();self.tree[field]=value
            with self.assertRaises(ha.GuardError):self.api.reconcile_enrollment(job)
            self.tree=before
        with self.assertRaises(ha.GuardError):self.api.reconcile_enrollment(dict(job,key_sha256='0'*64))
    def setUp(self):
        self.calls = []
        self.config = copy.deepcopy(CONFIG)
        self.meta = copy.deepcopy(META)
        self.core = copy.deepcopy(CORE)
        self.info = {"state": "idle", "backups": [self.core], "agent_errors": {}}
        self.items = [self.meta]
        self.tree = {"done": True, "reference": SLUG, "name": "backup_manager_partial_backup",
                     "uuid": "a" * 32, "errors": [], "child_jobs": []}
        self.api = ha.HomeAssistant(self.ws, self.http)

    def ws(self, kind, **body):
        self.calls.append((kind, body))
        return {"backup/config/info": {"config": self.config}, "backup/info": self.info,
                "backup/details": {"backup": self.core, "agent_errors": {}},
                "backup/generate": {"backup_job_id": "a" * 32}}[kind]

    def http(self, method, path, body=None, *, authorize=None):
        if method == "DELETE":
            self.assertIsNotNone(authorize)
            authorize()
        self.calls.append((method, path, body))
        if method == "DELETE":
            return {}
        return {"/backups/info": {"backups": self.items}, "/jobs/info": {"jobs": [self.tree]},
                "/backups/" + SLUG + "/info": self.meta,
                "/supervisor/info": {"addons": [{"slug": "example"}]}}[path]

    def test_inventory_and_exact_job_use_backup_role_info_routes(self):
        self.assertEqual(self.api.expected_components(), JOB["components"])
        self.assertEqual(self.api.find_job(dict(JOB, job_id="a" * 32))["slug"], SLUG)
        self.assertTrue(all(c[1].endswith("/info") for c in self.calls if c[0] == "GET"))

    def test_generate_names_exact_job_and_protects_local_agent(self):
        self.api.create_exact_job(NAME)
        self.assertIn(("backup/generate", dict(PARAMS, name=NAME, include_homeassistant=True)), self.calls)

    def test_enrollment_requires_our_fresh_completed_exact_job(self):
        job={k:v for k,v in JOB.items() if k!='instance_sha256'}
        with self.assertRaises(ha.GuardError):self.api.enroll_job(job)
        job['job_id']='a'*32
        self.assertEqual(self.api.enroll_job(job)['instance_sha256'],INSTANCE)
        self.tree['uuid']='b'*32
        with self.assertRaises(ha.GuardError):self.api.enroll_job(job)
        self.tree['uuid']='a'*32
        self.tree['child_jobs']=[{'done':True,'errors':['failed'],'child_jobs':[]}]
        with self.assertRaises(ha.GuardError):self.api.enroll_job(job)
        self.tree['child_jobs']=[]
        job['started']='2026-01-02T00:00:00+00:00'
        with self.assertRaises(ha.GuardError):self.api.enroll_job(job)

    def test_unsafe_settings_prevent_command(self):
        for chain, value in [
            (["agents", "hassio.local", "protected"], False),
            (["agents", "hassio.local", "retention"], {"copies": 2, "days": None}),
            (["retention", "days"], 7), (["schedule", "recurrence"], "daily"),
            (["create_backup", "password"], ""), (["create_backup", "include_database"], False),
            (["create_backup", "include_folders"], []), (["create_backup", "include_all_addons"], False),
            (["automatic_backups_configured"], False),
        ]:
            with self.subTest(chain=chain):
                self.config = copy.deepcopy(CONFIG)
                target = self.config
                for key in chain[:-1]:
                    target = target[key]
                target[chain[-1]] = value
                with self.assertRaises(ha.GuardError):
                    self.api.create_exact_job(NAME)
                self.assertFalse(any(c[0] == "backup/generate" for c in self.calls))

    def test_exact_match_reconciliation(self):
        self.assertEqual(self.api.find_job(JOB)["slug"], SLUG)
        self.meta["name"] = "Automatic backup"
        with self.assertRaisesRegex(ha.GuardError, "reconciliation"):
            self.api.find_job(JOB)
        self.meta["name"] = NAME
        self.items.append(self.meta.copy())
        with self.assertRaisesRegex(ha.GuardError, "reconciliation"):
            self.api.find_job(JOB)

    def test_component_errors_block_delivery(self):
        self.tree["child_jobs"].append({"done": True, "errors": ["failed"], "child_jobs": []})
        with self.assertRaises(ha.GuardError):
            self.api.find_job(JOB)
        self.tree["child_jobs"].clear()
        for target, key, value in [(self.core, "database_included", False), (self.meta, "errors", ["failure"]),
                                   (self.meta, "addons", []), (self.info, "agent_errors", {"x": "error"})]:
            with self.subTest(key=key):
                old = target.get(key)
                target[key] = value
                with self.assertRaises(ha.GuardError):
                    self.api.find_job(JOB)
                if old is None:
                    target.pop(key)
                else:
                    target[key] = old

    def test_local_delete_checked_and_scoped(self):
        record = dict(self.api.find_job(JOB), sha256="a" * 64)
        self.api.delete_local(JOB, record, lambda: None)
        self.assertEqual(self.calls[-1], ("DELETE", "/backups/" + SLUG, {"location": [".local"]}))
        self.meta["location_attributes"]["remote"] = self.meta["location_attributes"][".local"]
        with self.assertRaises(ha.GuardError):
            self.api.delete_local(JOB, record, lambda: None)
        self.assertEqual(sum(c[0] == "DELETE" for c in self.calls), 1)

    def test_notification_keeps_capacity_and_overdue_information(self):
        from unittest.mock import Mock
        sender = Mock()
        ha.HomeAssistant(self.ws, sender).notify("receiver_full", overdue=True)
        method, path, data = sender.call_args.args
        self.assertEqual((method, path), ("POST", "/core/api/services/persistent_notification/create"))
        self.assertIn("space", data["message"])
        self.assertIn("36 hours", data["message"])
