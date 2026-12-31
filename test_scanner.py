import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.serialization import Encoding
from scanner import scan, cbom, classify, cert_hits, x509
from app import create_app, render

EXAMPLE = Path(__file__).parent / 'example'
PEM = (EXAMPLE/'localhost.crt').read_bytes()


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_example(self):
        result = scan(EXAMPLE)
        self.assertEqual(len(result['findings']),7)
        self.assertEqual(result['files'],4)
        self.assertEqual(result['skipped'],[])

    def test_source(self):
        (self.root/'config.py').write_text('# AESGCM(key)\njwt.encode(data, key, algorithm="RS256")')
        result = scan(self.root)
        self.assertEqual({x['algorithm'] for x in result['findings']},{'JWT operation','RS256'})
        self.assertTrue(all(x['line']==2 for x in result['findings']))

    def test_jwt_unknown(self):
        (self.root/'app.ts').write_text('jwt.sign(user,secret)')
        result = scan(self.root)
        self.assertEqual(result['findings'][0]['status'],'Review')
        self.assertFalse(cbom(result)['components'])

    def test_policy(self):
        self.assertEqual(classify('HS256')[0],'Symmetric / hash')
        self.assertEqual(classify('ML-DSA-65')[0],'PQC')
        self.assertIn('ML-KEM',classify('ECDH')[1])
        self.assertIn('ML-DSA',classify('ES256')[1])

    def test_dates_and_der(self):
        der = x509.load_pem_x509_certificate(PEM).public_bytes(Encoding.DER)
        for year, status in [(2000,'Not yet valid'),(2050,'Expired')]:
            hits = list(cert_hits(der,datetime(year,1,1,tzinfo=timezone.utc)))
            self.assertEqual(hits[0][2]['validity'],status)
            self.assertEqual(hits[0][2]['key_bits'],2048)

    def test_bundle(self):
        (self.root/'chain.pem').write_bytes(PEM+PEM)
        self.assertEqual(len(scan(self.root)['findings']),4)

    def test_bad_files(self):
        for name,value in [('bad.py','def ()'),('bad.crt','invalid'),('large.js','a'*1048577)]:
            (self.root/name).write_text(value)
        self.assertEqual(len(scan(self.root)['skipped']),3)

    def test_exclusions(self):
        (self.root/'node_modules').mkdir()
        (self.root/'node_modules/lib.js').write_text("createHash('sha256')")
        (self.root/'sample.key').write_bytes(b'dummy')
        self.assertEqual(scan(self.root)['files'],0)

    def test_privacy(self):
        (self.root/'a.js').write_text('const algorithm="RS256"; const secret="do-not-export"')
        result = scan(self.root)
        result['project'] = '</script><script>alert(1)</script>'
        html = render(result,cbom(result))
        self.assertNotIn('do-not-export',html)
        self.assertNotIn(result['project'],html)

    def test_exports(self):
        bom = cbom(scan(EXAMPLE))
        self.assertEqual(bom['specVersion'],'1.6')
        self.assertEqual(len(set(c['bom-ref'] for c in bom['components'])),6)

    def test_routes(self):
        client = TestClient(create_app(EXAMPLE))
        self.assertEqual(client.get('/api/report').json()['files'],4)
        self.assertEqual(client.get('/api/cbom').json()['bomFormat'],'CycloneDX')
        self.assertIn('Migration review',client.get('/').text)
        self.assertEqual(client.get('/',headers={'host':'invalid.example'}).status_code,400)
