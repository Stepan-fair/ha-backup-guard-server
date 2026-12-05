import http.client, io, json, threading, unittest
from contextlib import contextmanager
from guardlib.ingress import IngressServer, Csrf


class CsrfTests(unittest.TestCase):
    def test_user_expiry_clock_and_process_binding(self):
        now=[1000];csrf=Csrf(clock=lambda:now[0])
        value=csrf.issue('a'*32)
        self.assertTrue(csrf.check('a'*32,value))
        self.assertFalse(csrf.check('b'*32,value))
        self.assertFalse(Csrf(clock=lambda:1000).check('a'*32,value))
        now[0]=999;self.assertFalse(csrf.check('a'*32,value))
        now[0]=1900;self.assertFalse(csrf.check('a'*32,value))
        for value in (None,'x'*2000,'0:'+'0'*64):self.assertFalse(csrf.check('a'*32,value))


class IngressTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        self.server=IngressServer(('127.0.0.1',0),lambda:{'role':'client'},
            lambda user,body:self.calls.append((user,body)) or {'ok':True},trusted_peer='127.0.0.1')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
        self.headers={'Remote-User-Id':'a'*32,'Remote-User-Groups':'system-admin'}

    def request(self,path,method='GET',body=None,headers=None):
        c=http.client.HTTPConnection(*self.server.server_address,timeout=3)
        try:
            c.request(method,path,body,headers or {})
            r=c.getresponse();return r.status,dict(r.getheaders()),r.read()
        finally:c.close()

    def test_requires_supervisor_tcp_peer_and_admin_not_forwarded_headers(self):
        for headers in ({},dict(self.headers,**{'Remote-User-Groups':'system-users'}),
                        {'X-Forwarded-For':'172.30.32.2',**self.headers}):
            if 'X-Forwarded-For' in headers:self.server.trusted_peer='172.30.32.2'
            self.assertEqual(self.request('/api/state',headers=headers)[0],403)
        self.assertEqual(self.calls,[])

    def test_authenticated_state_and_csrf_protected_action(self):
        status,headers,raw=self.request('/api/state',headers=self.headers)
        self.assertEqual(status,200);self.assertEqual(headers['Cache-Control'],'no-store')
        token=json.loads(raw)['csrf']
        body=json.dumps({'action':'pause'})
        h=dict(self.headers,**{'Content-Type':'application/json','X-Backup-Guard-CSRF':token})
        self.assertEqual(self.request('/api/action','POST',body,h)[0],200)
        self.assertEqual(self.calls,[('a'*32,{'action':'pause'})])
        for changed in (dict(h,**{'Remote-User-Id':'b'*32}),dict(h,**{'Content-Type':'text/plain'}),
                        dict(h,**{'X-Backup-Guard-CSRF':'bad'})):
            self.assertEqual(self.request('/api/action','POST',body,changed)[0],403)
        self.assertEqual(len(self.calls),1)

    def test_ambiguous_malformed_and_oversized_requests_never_dispatch(self):
        token=json.loads(self.request('/api/state',headers=self.headers)[2])['csrf']
        h=dict(self.headers,**{'Content-Type':'application/json','X-Backup-Guard-CSRF':token})
        for raw in ('{"action":"pause","action":"resume"}','[]','{"x":NaN}',' '*65537):
            self.assertIn(self.request('/api/action','POST',raw,h)[0],(400,413))
        self.assertEqual(self.request('/api/action?extra=1','POST','{}',h)[0],404)
        self.assertEqual(self.request('/api/action')[0],403)
        self.assertEqual(self.calls,[])

    def test_exceptions_and_dynamic_values_do_not_leak_into_error_pages(self):
        def broken():raise ValueError('PRIVATE SENTINEL')
        self.server.status=broken
        status,_,raw=self.request('/api/state',headers=self.headers)
        self.assertEqual(status,503);self.assertNotIn(b'PRIVATE SENTINEL',raw)
        status,headers,raw=self.request('/',headers=self.headers)
        self.assertEqual(status,200)
        self.assertIn("default-src 'none'",headers['Content-Security-Policy'])
        self.assertNotIn(b'PRIVATE SENTINEL',raw)

    def test_archive_download_checks_admin_and_streams_exact_range(self):
        from guardlib.downloads import Downloads
        from unittest.mock import Mock
        tickets=Downloads()
        @contextmanager
        def opened(record):yield io.BytesIO(b'0123456789'),lambda:None
        tickets.prepare('a'*32,Mock(open_verified=opened),
                        dict(slug='0123abcd',sha256='a'*64,bytes=10),lambda:None)
        self.addCleanup(tickets.close);self.server.download=tickets.open
        path='/'+tickets.link('a'*32)
        self.assertEqual(self.request(path)[0],403)
        other=dict(self.headers,**{'Remote-User-Id':'b'*32})
        self.assertEqual(self.request(path,headers=other)[0],409)
        status,h,body=self.request(path,headers=dict(self.headers,Range='bytes=3-5'))
        self.assertEqual((status,body),(206,b'345'))
        self.assertEqual(h['Content-Range'],'bytes 3-5/10')
        self.assertEqual(h['Content-Length'],'3')
        self.assertEqual(h['ETag'],'"'+'a'*64+'"')
        self.assertEqual(self.request(path,headers=self.headers)[2],b'0123456789')

    def test_download_disconnect_never_appends_an_error_to_archive(self):
        @contextmanager
        def broken(*args):
            calls=[0]
            def check():
                calls[0]+=1
                if calls[0]>1:raise ValueError('PRIVATE SENTINEL')
            yield dict(start=0,end=299999,status=200,record=dict(slug='0123abcd',bytes=300000),
                       etag='"test"',stream=io.BytesIO(b'x'*300000),check=check)
        self.server.download=broken
        c=http.client.HTTPConnection(*self.server.server_address,timeout=3)
        self.addCleanup(c.close)
        c.request('GET','/download/'+'a'*48,headers=self.headers)
        r=c.getresponse();self.assertEqual(r.status,200)
        with self.assertRaises(http.client.IncompleteRead) as caught:r.read()
        self.assertEqual(caught.exception.partial,b'x'*(256*1024))

