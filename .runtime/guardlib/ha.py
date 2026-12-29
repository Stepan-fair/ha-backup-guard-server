"""Narrow, non-retrying interface to the local HA Core and Supervisor."""
from contextlib import contextmanager
from datetime import datetime
import hashlib
import http.client
import json
import re

from .protocol import validate_record


class GuardError(RuntimeError):
    """Only fixed reason codes may cross the diagnostic boundary."""


def require(condition, code):
    if not condition:
        raise GuardError(code)


LIMIT = 4 * 1024 * 1024
LOCAL = "hassio.local"
JOB_NAME = re.compile(r"Backup Guard [0-9a-f]{32}")
SLUG = re.compile(r"[0-9a-f]{8}")
JOB_ID = re.compile(r"[0-9a-f]{32}")


def check_slug(value):
    require(isinstance(value, str) and SLUG.fullmatch(value), "invalid_slug")
    return value


def _decode(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "invalid_ha_reply")
        return result
    require(len(raw) <= LIMIT, "ha_reply_too_large")
    return json.loads(raw, object_pairs_hook=unique)


class LocalAPI:
    """No redirects, proxy environment, arbitrary hosts, or write retries."""
    def __init__(self, token):
        require(isinstance(token, str) and token and token.isascii() and
                not any(c.isspace() for c in token), "supervisor_token_missing")
        self._token = token

    @contextmanager
    def _request(self, method, path, body, authorize=None):
        connection = http.client.HTTPConnection("supervisor", timeout=20)
        try:
            data = None if body is None else json.dumps(body).encode()
            if authorize is not None:
                connection.connect()
                authorize()
            connection.request(method, path, data, {"Authorization": "Bearer " + self._token,
                                                  "Content-Type": "application/json"})
            response = connection.getresponse()
            require(response.status == 200 or
                    (response.status == 201 and path == "/core/api/states/sensor.backup_guard"),
                    "supervisor_rejected")
            yield response
        except GuardError:
            raise
        except Exception:
            raise GuardError("supervisor_unavailable") from None
        finally:
            connection.close()

    def http(self, method, path, body=None, *, authorize=None):
        allowed = {
            "GET": r"/(?:backups/info|supervisor/info|mounts/info|backups/[0-9a-f]{8}/info|jobs/info)",
            "DELETE": r"/backups/[0-9a-f]{8}",
            "POST": r"/(?:addons/self/restart|core/api/(?:services/persistent_notification/(?:create|dismiss)|states/sensor\.backup_guard))",
        }
        require(method in allowed and re.fullmatch(allowed[method], path), "invalid_ha_route")
        if method == "DELETE":
            require(body == {"location": [".local"]} and callable(authorize), "invalid_ha_route")
        with self._request(method, path, body, authorize) as response:
            result = _decode(response.read(LIMIT + 1))
        if path.startswith("/core/"):
            return result
        require(isinstance(result, dict) and result.get("result") == "ok", "supervisor_rejected")
        return result["data"]

    @contextmanager
    def download(self, slug):
        with self._request("GET", "/backups/" + check_slug(slug) + "/download?location=.local", None) as stream:
            yield stream

    @contextmanager
    def read_archive(self,location,slug):
        from .native_volume import _NAME
        require(_NAME.fullmatch(location) and not location.startswith('.'),'invalid_ha_route')
        path='/backups/'+check_slug(slug)+'/download?location='+location
        with self._request('GET',path,None) as response:
            yield response

    def delete_archive(self,location,record,authorization):
        """One named location only. No local, global or fallback DELETE."""
        from .native_volume import _NAME
        validate_record(record)
        require(_NAME.fullmatch(location) and not location.startswith('.') and
                JOB_NAME.fullmatch(record['name']) and callable(authorization),'invalid_ha_route')
        path='/backups/'+check_slug(record['slug'])
        row=self.http('GET',path+'/info')
        attrs=row['location_attributes']
        require(set(attrs)=={location} and attrs[location].get('protected') is True
                and attrs[location]['size_bytes']==record['bytes']
                and row['name']==record['name'] and row['date']==record['date']
                and row['slug']==record['slug'],'inventory_reconciliation')
        def check():
            with authorization():pass
        with self._request('DELETE',path,{'location':[location]},check) as resp:
            require(_decode(resp.read(LIMIT+1)).get('result')=='ok','supervisor_rejected')

    def send_archive(self,location,record,stream):
        """One bounded multipart upload. Never retry a POST on an ambiguous result."""
        import secrets
        from .native_volume import _NAME
        validate_record(record)
        require(_NAME.fullmatch(location) and JOB_NAME.fullmatch(record['name']),'invalid_ha_route')
        boundary=secrets.token_hex(32)
        filename='guard-'+secrets.token_hex(24)+'.tar'
        prefix=(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                'Content-Type: application/x-tar\r\n\r\n').encode('ascii')
        suffix=f'\r\n--{boundary}--\r\n'.encode('ascii')
        connection=http.client.HTTPConnection('supervisor',timeout=120)
        try:
            path='/backups/new/upload?location='+location+'&filename='+filename
            connection.putrequest('POST',path)
            connection.putheader('Authorization','Bearer '+self._token)
            connection.putheader('Content-Type','multipart/form-data; boundary='+boundary)
            connection.putheader('Content-Length',str(len(prefix)+record['bytes']+len(suffix)))
            connection.endheaders()
            connection.send(prefix)
            left=record['bytes']
            while left:
                block=stream.read(min(left,256*1024))
                require(block and len(block)<=left,'local_changed')
                connection.send(block)
                left-=len(block)
            require(not stream.read(1),'local_changed')
            connection.send(suffix)
            response=connection.getresponse()
            require(response.status==200,'supervisor_rejected')
            reply=_decode(response.read(LIMIT+1))
            require(reply.get('result')=='ok' and reply.get('data')=={'slug':record['slug']},'supervisor_rejected')
        finally:
            connection.close()

    def download_range(self, slug, start, size, total):
        """Read only an exact range of the encrypted local file, without retries."""
        slug = check_slug(slug)
        require(type(start) is int and type(size) is int and type(total) is int
                and 0 <= start < total < 2**63 and 1 <= size <= 8 * 1024**2
                and start + size <= total, 'invalid_download_range')
        end = start + size - 1
        connection = http.client.HTTPConnection('supervisor', timeout=30)
        try:
            connection.request('GET', '/backups/' + slug + '/download?location=.local',
                headers={'Authorization': 'Bearer ' + self._token, 'Range': f'bytes={start}-{end}',
                         'Accept-Encoding': 'identity'})
            response = connection.getresponse()
            require(response.status == 206 and
                    response.getheader('Content-Range') == f'bytes {start}-{end}/{total}' and
                    response.getheader('Content-Length') == str(size) and
                    response.getheader('Content-Encoding') in (None, 'identity'), 'download_range_changed')
            data = response.read(size + 1)
            require(len(data) == size, 'download_incomplete')
            return data
        except GuardError:
            raise
        except Exception:
            raise GuardError('supervisor_unavailable') from None
        finally:
            connection.close()

    def ws(self, kind, *, authorize=None, **fields):
        import websocket
        require(kind in {"backup/config/info", "backup/info", "backup/details", "backup/generate"}, "invalid_ha_route")
        sock = None
        try:
            sock = websocket.create_connection("ws://supervisor/core/websocket", timeout=20,
                                               http_no_proxy=["*"], redirect_limit=0,
                                               suppress_origin=True)
            require(sock.getstatus() == 101, "ha_handshake")
            original = sock.frame_buffer.recv_strict
            def bounded(n):
                require(n <= LIMIT, "ha_reply_too_large")
                return original(n)
            sock.frame_buffer.recv_strict = bounded

            def read():
                frame = sock.recv_frame()
                require(frame.fin and frame.opcode == 1, "invalid_ha_reply")
                return _decode(frame.data)
            require(read().get("type") == "auth_required", "ha_handshake")
            sock.send(json.dumps({"type": "auth", "access_token": self._token}))
            require(read().get("type") == "auth_ok", "ha_auth")
            if authorize is not None:
                authorize()
            sock.send(json.dumps({"id": 1, "type": kind, **fields}))
            reply = read()
            require(reply.get("type") == "result" and reply.get("id") == 1 and
                    reply.get("success") is True, "ha_rejected")
            return reply["result"]
        except GuardError:
            raise
        except Exception:
            raise GuardError("ha_unavailable") from None
        finally:
            if sock:
                sock.shutdown()


def components(addons):
    require(type(addons) is list and len(addons) <= 1000, "component_mismatch")
    names = [a["slug"] for a in addons]
    require(all(isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", n) for n in names),
            "component_mismatch")
    result = sorted(["homeassistant", "ssl", *names])
    require(len(set(result)) == len(result), "component_mismatch")
    return result


def check_job_tree(tree):
    pending = [tree]
    count = 0
    while pending:
        item = pending.pop()
        count += 1
        require(count <= 4096 and item.get("done") is True and item.get("errors") == []
                and isinstance(item.get("child_jobs"), list), "component_failure")
        pending.extend(item["child_jobs"])


class HomeAssistant:
    def __init__(self, ws, http):
        self._ws = ws
        self._http = http

    @staticmethod
    def _readiness(c):
        create=c["create_backup"]
        agent=c["agents"].get(LOCAL,{})
        blank={"copies":None,"days":None}
        return dict(
            encrypted=(c["automatic_backups_configured"] is True and agent.get("protected",True) is True
                       and isinstance(create.get("password"),str) and bool(create["password"].strip())),
            scope=(create["agent_ids"]==[LOCAL] and create["include_all_addons"] is True
                   and create["include_database"] is True and create["include_folders"]==["ssl"]),
            schedule=c["schedule"]["recurrence"]=="never",
            retention=c["retention"]==blank and agent.get("retention") in (None,blank))

    def readiness(self):
        return self._readiness(self._ws("backup/config/info")["config"])

    def config(self):
        c=self._ws("backup/config/info")["config"]
        require(all(self._readiness(c).values()),"unsafe_ha_settings")
        return c["create_backup"]["password"]

    def info(self):
        result = self._ws("backup/info")
        require(result["agent_errors"] == {}, "ha_agent_errors")
        require(result["state"] == "idle", "ha_busy")
        require(isinstance(result["backups"], list), "invalid_ha_reply")
        return result

    def details(self, slug):
        reply = self._ws("backup/details", backup_id=check_slug(slug))
        require(reply["agent_errors"] == {}, "ha_agent_errors")
        return reply["backup"]

    def expected_components(self):
        return components(self._http("GET", "/supervisor/info")["addons"])

    def create_exact_job(self, name, key_sha=None, authorize=None):
        require(JOB_NAME.fullmatch(name), "invalid_job_name")
        password = self.config()
        require(key_sha is None or hashlib.sha256(password.encode()).hexdigest() == key_sha,
                "encryption_key_changed")
        result = self._ws("backup/generate", agent_ids=[LOCAL], include_all_addons=True, include_database=True,
                          include_folders=["ssl"], include_homeassistant=True, name=name, password=password,
                          **({"authorize": authorize} if authorize is not None else {}))
        job_id = result.get("backup_job_id")
        require(isinstance(job_id, str) and JOB_ID.fullmatch(job_id), "create_unknown")
        return job_id

    def local_inventory(self):
        entries = self._http("GET", "/backups/info")["backups"]
        require(isinstance(entries, list), "invalid_ha_reply")
        return [e for e in entries if ".local" in e["location_attributes"]]

    def find_job(self, job, *, verify_job=True):
        require(JOB_NAME.fullmatch(job["name"]), "invalid_job_name")
        info = self.info()
        core_matches = [b for b in info["backups"] if b["name"] == job["name"]]
        matches = [b for b in self.local_inventory() if b["name"] == job["name"]]
        require(len(matches) == len(core_matches) == 1, "create_reconciliation")
        slug = check_slug(matches[0]["slug"])
        require(core_matches[0]["backup_id"] == slug, "create_reconciliation")
        core = self.details(slug)
        meta = self._http("GET", "/backups/" + slug + "/info")
        require(core and meta["slug"] == core["backup_id"] == slug and
                core["name"] == meta["name"] == job["name"], "create_reconciliation")
        if verify_job:
            trees = self._http("GET", "/jobs/info")["jobs"]
            found = [tree for tree in trees if tree.get("reference") == slug and
                     tree.get("name") == "backup_manager_partial_backup" and
                     ("job_id" not in job or tree.get("uuid") == job["job_id"])]
            require(len(found) == 1, "create_reconciliation")
            check_job_tree(found[0])
        local = meta["location_attributes"][".local"]
        require(not meta.get("errors") and not core.get("errors") and
                core["date"] == meta["extra"].get("supervisor.backup_request_date", meta["date"]) and
                core["extra_metadata"].get("instance_id") == meta["extra"]["instance_id"] and
                core["homeassistant_included"] is True and core["database_included"] is True and
                meta["homeassistant_exclude_database"] is False and meta["homeassistant"] and
                local["protected"] is True and meta["type"] == "partial" and
                core["folders"] == meta["folders"] == ["ssl"] and
                components(core["addons"]) == components(meta["addons"]) == job["components"] and
                datetime.fromisoformat(meta["date"]) >= datetime.fromisoformat(job["started"]) and
                hashlib.sha256(meta["extra"]["instance_id"].encode()).hexdigest() == job["instance_sha256"],
                "component_mismatch")
        record = dict(slug=slug, name=job["name"], date=meta["date"], type="partial", bytes=local["size_bytes"],
                      components=job["components"], instance_sha256=job["instance_sha256"])
        validate_record(dict(record, sha256="0" * 64))
        return record

    def enroll_job(self,job):
        """Learn installation identity only from our freshly created exact job.

        A backup imported from another installation cannot establish identity.
        A lost create response is deliberately not auto-adopted or retried.
        """
        require(type(job.get('job_id')) is str and JOB_ID.fullmatch(job['job_id']), 'create_reconciliation')
        self.info()
        matches=[b for b in self.local_inventory() if b['name']==job['name']]
        require(len(matches)==1,'create_reconciliation')
        slug=check_slug(matches[0]['slug'])
        meta=self._http('GET','/backups/'+slug+'/info')
        instance=meta.get('extra',{}).get('instance_id')
        require(type(instance) is str and 1<=len(instance)<=128,'component_mismatch')
        enrolled=dict(job,instance_sha256=hashlib.sha256(instance.encode()).hexdigest())
        self.find_job(enrolled)
        return enrolled

    def reconcile_enrollment(self,job):
        """Explicitly recover a lost create reply, never guess or create again."""
        require('job_id' not in job and JOB_NAME.fullmatch(job['name']),'create_reconciliation')
        require(hashlib.sha256(self.config().encode()).hexdigest()==job['key_sha256'],'encryption_key_changed')
        info=self.info()
        local=[b for b in self.local_inventory() if b['name']==job['name']]
        core=[b for b in info['backups'] if b['name']==job['name']]
        require(len(local)==len(core)==1,'create_reconciliation')
        slug=check_slug(local[0]['slug']);require(core[0]['backup_id']==slug,'create_reconciliation')
        trees=self._http('GET','/jobs/info')['jobs']
        matches=[t for t in trees if t.get('reference')==slug and t.get('name')=='backup_manager_partial_backup']
        require(len(matches)==1,'create_reconciliation');check_job_tree(matches[0])
        uuid=matches[0].get('uuid');require(type(uuid) is str and JOB_ID.fullmatch(uuid),'create_reconciliation')
        return self.enroll_job(dict(job,job_id=uuid))

    @staticmethod
    def inventory_fingerprint(entry):
        return hashlib.sha256(json.dumps(entry,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()

    def historical_inventory(self):
        entries=[e for e in self.local_inventory() if JOB_NAME.fullmatch(e['name'])]
        require(len(entries)<=1000,'inventory_reconciliation')
        result={check_slug(e['slug']):self.inventory_fingerprint(e) for e in entries}
        require(len(result)==len(entries),'inventory_reconciliation')
        return result

    def delete_local(self, job, record, final_check):
        validate_record(record)
        actual = self.find_job(job, verify_job=False)
        require(dict(actual, sha256=record["sha256"]) == record, "local_changed")
        slug = record["slug"]
        info = self._http("GET", "/backups/" + slug + "/info")
        require(set(info["location_attributes"]) == {".local"} and info["name"] == job["name"], "local_changed")
        self._http("DELETE", "/backups/" + slug, {"location": [".local"]}, authorize=final_check)

    def notify(self, code, *, overdue=False):
        body = {"notification_id": "backup_guard"}
        if code is None and not overdue:
            operation = "dismiss"
        else:
            operation = "create"
            messages = {
                "receiver_full": "The archive volume has insufficient space. New backup jobs are on hold.",
                "source_full": "The source has insufficient space for a backup and its required free-space reserve.",
                "create_reconciliation": "Check the pending backup job in Home Assistant before starting another.",
                "delete_reconciliation": "Check the local inventory. The previous deletion has an unknown outcome.",
                "local_limit": "The local backup limit has been reached. Check restore acceptance and retention settings.",
                "receiver_degraded": "Archive verification failed. Inspect the volume and request a recheck.",
                "volume_unavailable": "The expected archive volume is unavailable or read-only.",
                "unsafe_ha_settings": "Check backup encryption, components, schedule and retention settings.",
            }
            text = []
            if code:
                require(re.fullmatch("[a-z_]{1,64}", code), "invalid_status")
                text.append(messages.get(code, "Backup Guard requires attention (" + code + ")."))
            if overdue:
                text.append("No verified off-site backup from the last 36 hours.")
            body.update(title="Backup Guard", message=" ".join(text))
        self._http("POST", "/core/api/services/persistent_notification/" + operation, body)

    def status(self, code):
        require(re.fullmatch("[A-Za-z_]{1,64}", code), "invalid_status")
        self._http("POST", "/core/api/states/sensor.backup_guard", {"state": code})
