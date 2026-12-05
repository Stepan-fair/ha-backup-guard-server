"""Bounded admin-only Supervisor Ingress; no published management listener.

Supervisor strips remote-user headers and adds its authenticated user's groups.
Trust requires BOTH its actual TCP address and the system-admin group. Forwarded
addresses, Host, Origin and X-Ingress-Path never grant authority or enter HTML.
"""
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import secrets
from socketserver import ThreadingMixIn
import threading
import time

MAX_BODY=65536
ASSETS=Path(__file__).with_name('web')
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"


class Csrf:
    def __init__(self, *, clock=time.time):
        self.key=secrets.token_bytes(32);self.clock=clock

    def _mac(self,user,issued):
        return hmac.new(self.key,(user+':'+issued).encode(),hashlib.sha256).hexdigest()

    def issue(self,user):
        issued=str(int(self.clock()))
        return issued+':'+self._mac(user,issued)

    def check(self,user,value):
        if type(value) is not str or not re.fullmatch(r'[0-9]{1,16}:[a-f0-9]{64}',value):return False
        issued,mac=value.split(':')
        return 0<=self.clock()-int(issued)<900 and hmac.compare_digest(self._mac(user,issued),mac)


class IngressServer(ThreadingMixIn,HTTPServer):
    daemon_threads=True
    block_on_close=False
    request_queue_size=8

    def __init__(self,address,status,action,*,trusted_peer='172.30.32.2',download=None):
        self.status,self.action,self.trusted_peer=status,action,trusted_peer
        self.csrf=Csrf();self.slots=threading.BoundedSemaphore(4)
        self.download=download
        super().__init__(address,Handler)

    def get_request(self):
        stream,address=super().get_request();stream.settimeout(10)
        return stream,address

    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise

    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()

    def handle_error(self,*_):
        # Never log incoming headers, invitations, exceptions or paths.
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.0'
    server_version='BackupGuard'
    sys_version=''

    def log_message(self,*_):pass

    def send_error(self,code,message=None,explain=None):
        self.reply(code,{'error':'request_rejected'})

    def reply(self,status,body,mime='application/json; charset=utf-8'):
        data=body if type(body) is bytes else json.dumps(body,ensure_ascii=True,allow_nan=False).encode()
        if len(data)>MAX_BODY:status,data=503,b'{"error":"response_unavailable"}'
        self.close_connection=True
        self.send_response(status)
        for key,value in {'Content-Type':mime,'Content-Length':str(len(data)),
                          'Cache-Control':'no-store','Content-Security-Policy':CSP,
                          'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
                          'Connection':'close','Permissions-Policy':'camera=(), microphone=(), geolocation=()'}.items():
            self.send_header(key,value)
        self.end_headers();self.wfile.write(data)

    def one(self,key):
        values=self.headers.get_all(key,[])
        return values[0] if len(values)==1 else None

    def user(self):
        if self.client_address[0]!=self.server.trusted_peer:return None
        user,groups=self.one('Remote-User-Id'),self.one('Remote-User-Groups')
        if (type(user) is not str or not re.fullmatch('[a-f0-9]{32}',user)
                or type(groups) is not str or len(groups)>256
                or 'system-admin' not in groups.split(',')):return None
        return user

    def do_GET(self):
        if self.path=='/health' and self.client_address[0] in ('127.0.0.1',self.server.trusted_peer):
            self.reply(200,{'ok':True});return
        user=self.user()
        if user is None:self.reply(403,{'error':'admin_required'});return
        match=re.fullmatch('/download/([a-f0-9]{48})',self.path)
        if match and self.server.download is not None:
            self.download(user,match[1]);return
        if self.path=='/api/state':
            try:result=dict(self.server.status(),csrf=self.server.csrf.issue(user))
            except Exception:self.reply(503,{'error':'state_unavailable'});return
            self.reply(200,result);return
        assets={'/':('index.html','text/html; charset=utf-8'),
                '/app.js':('app.js','text/javascript; charset=utf-8'),
                '/app.css':('app.css','text/css; charset=utf-8')}
        if self.path not in assets:self.reply(404,{'error':'not_found'});return
        name,mime=assets[self.path]
        try:data=(ASSETS/name).read_bytes()
        except OSError:self.reply(503,{'error':'page_unavailable'});return
        self.reply(200,data,mime)

    def download(self,user,token):
        started=False
        try:
            with self.server.download(user,token,self.one('Range'),self.one('If-Range')) as item:
                length=item['end']-item['start']+1
                self.close_connection=True
                self.send_response(item['status'])
                headers={'Content-Type':'application/octet-stream','Content-Length':str(length),
                         'Content-Disposition':'attachment; filename="'+item['record']['slug']+'.tar"',
                         'ETag':item['etag'],'Accept-Ranges':'bytes','Cache-Control':'no-store',
                         'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
                         'Content-Security-Policy':CSP,'Connection':'close'}
                if item['status']==206:headers['Content-Range']=f"bytes {item['start']}-{item['end']}/{item['record']['bytes']}"
                for key,value in headers.items():self.send_header(key,value)
                self.end_headers();started=True
                while length:
                    item['check']();block=item['stream'].read(min(length,256*1024))
                    if not block:raise ValueError('Archive shortened')
                    self.wfile.write(block);length-=len(block)
                item['check']()
        except Exception:
            if not started:self.reply(409,{'error':'download_unavailable'})
            self.close_connection=True

    def do_POST(self):
        user=self.user()
        if (user is None or self.one('Content-Type')!='application/json'
                or not self.server.csrf.check(user,self.one('X-Backup-Guard-CSRF'))):
            self.reply(403,{'error':'admin_or_csrf_required'});return
        if self.path!='/api/action':self.reply(404,{'error':'not_found'});return
        length=self.one('Content-Length')
        if (self.headers.get_all('Transfer-Encoding') or type(length) is not str
                or not re.fullmatch('[0-9]{1,8}',length)):
            self.reply(400,{'error':'invalid_length'});return
        if not 1<=int(length)<=MAX_BODY:self.reply(413,{'error':'request_too_large'});return
        def unique(pairs):
            result=dict(pairs)
            if len(result)!=len(pairs):raise ValueError
            return result
        def invalid(_):raise ValueError
        try:
            raw=self.rfile.read(int(length))
            if len(raw)!=int(length):raise ValueError
            body=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
            if type(body) is not dict:raise ValueError
        except (ValueError,RecursionError,UnicodeError):
            self.reply(400,{'error':'invalid_json'});return
        try:result=self.server.action(user,body)
        except Exception:self.reply(409,{'error':'action_rejected'});return
        self.reply(200,result)
