import unittest
from guardlib.chunk_protocol import make_chunk,read_chunk,make_receipt,read_receipt
from guardlib.protocol import Signer,open_message
from test_chunks import record


class ChunkProtocolTests(unittest.TestCase):
    def test_signed_receipt_rejects_boolean_in_place_of_integer(self):
        request=self.read(self.request())
        raw=make_receipt(self.server,request,1)
        body=open_message(raw,self.server.public_key)
        for field in ('version','fence','index'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                changed=dict(body,**{field:bool(body[field])})
                read_receipt(self.server.seal(changed),self.server.public_key,request,self.record)

    def setUp(self):
        self.client,self.server=Signer.generate(),Signer.generate()
        self.binding=dict(pair_id='pair-a',source_instance='1'*64,receiver_id='server-a',
                          volume_uuid='01234567-89ab-cdef-0123-456789abcdef',epoch='a'*32)
        self.grant=dict(receiver_boot='b'*32,session='c'*32,fence=1)
        self.data=b'X'*16384
        self.record=record(self.data)

    def request(self):
        return make_chunk(self.client,self.binding,self.grant,self.record,0,self.data[:4096],chunk_bytes=4096)

    def read(self,raw):
        return read_chunk(raw,self.client.public_key,self.binding,self.record,chunk_bytes=4096)

    def test_receipt_binds_archive_chunk_pair_and_fresh_nonce(self):
        raw=self.request()
        request=self.read(raw)
        receipt=make_receipt(self.server,request,3)
        self.assertEqual(read_receipt(receipt,self.server.public_key,request,self.record),3)
        later=self.read(self.request())
        self.assertNotEqual(later['nonce'],request['nonce'])
        with self.assertRaises(ValueError):read_receipt(receipt,self.server.public_key,later,self.record)
        with self.assertRaises(ValueError):read_receipt(receipt,self.client.public_key,request,self.record)

    def test_valid_signature_cannot_change_archive_epoch_or_pair(self):
        raw=self.request();body=open_message(raw,self.client.public_key)
        for key,value in [('pair_id','pair-b'),('epoch','d'*32),('record_sha256','0'*64),
                          ('bytes',1),('index',True),('nonce','invalid'),('chunk_bytes',8192)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                self.read(self.client.seal(dict(body,**{key:value})))
        with self.assertRaises(ValueError):self.read(self.client.seal(dict(body,extra='bad')))

    def test_receipt_cannot_skip_past_end_or_go_back(self):
        request=self.read(self.request())
        for value in (0,-1,True,5):
            with self.subTest(value=value),self.assertRaises(ValueError):
                raw=make_receipt(self.server,request,value)
                read_receipt(raw,self.server.public_key,request,self.record)
