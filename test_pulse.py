# تست‌های آفلاین، بدون دسترسی به سرور یا استفاده از اطلاعات واقعی
import contextlib, tempfile, unittest, json, base64
from pathlib import Path
from collections import Counter
import build as b
from engine import parse,rename,decode,public

URI='vless://12345678-1234-4321-8123-123456789012@example.org:443?security=tls&type=ws&path=%2Fabc'
class PulseTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.enterContext(contextlib.chdir(d.name))
    def test_roundtrip(self):
        n=parse(URI)
        self.assertEqual(parse(rename(n,'🇮🇷 نمونه'))['id'],n['id'])
        self.assertNotEqual(parse(URI+'&sni=other.example')['id'],n['id'])
    def test_bad(self):
        for line in ['bad','vmess://???',URI+'&allowInsecure=1',URI+'&type=ws']:
            with self.assertRaises(Exception): parse(line)
    def test_private(self):
        for addr in ['127.0.0.1','10.0.0.1','169.254.169.254','::1']:
            with self.assertRaises(ValueError): public(addr)
    def test_state(self):
        h={}
        for t in range(25): h=b.update(h,{'exit':'a'},3600*t)
        self.assertEqual(h['streak'],25)
        self.assertEqual(b.update(h,{'exit':'b'},90000)['streak'],1)
        self.assertEqual(b.update(h,None,90000)['streak'],0)
    def test_reports(self):
        b.write('reports/mci.json',dict(at=10,operator='mci',results={'a':60}))
        b.write('reports/mtn.json',[])
        self.assertEqual(b.recent(11),{'mci':{'a':60}})
        self.assertEqual(b.recent(7210),{})
    def test_exports(self):
        nodes=[];state={}
        for i in range(12):
            n=parse(URI.replace('example.org',str(i)+'.example.org'))
            n.update(groups=['heavy'],result=dict(exit='e',country='DE',entry='XX',ms=900,tags=[]))
            state[n['id']]=b.update({},n['result'],100);nodes.append(n)
        top=nodes[-1]['id']
        self.assertEqual(b.publish(nodes,state,Counter(tested=12),100,{'mci':{top:123}}),0)
        self.assertEqual(len(Path('top10/configs.txt').read_text().splitlines()),10)
        self.assertEqual(len(Path('fast/configs.txt').read_text().splitlines()),1)
        self.assertEqual(parse(Path('iran/configs.txt').read_text())['id'],top)
        self.assertIn('#profile-title:',decode(Path('top100.txt').read_text()))
        self.assertEqual(b.publish([],{},Counter(),101,{}),2)
        self.assertEqual(Path('top100.txt').read_text(),'')
    def test_settings(self):
        self.assertTrue(b.OPS)
        b.S['template'].format(**dict.fromkeys('country brand flag entry ms protocol id title'.split(),'X'))
        self.assertTrue(1<=b.S['workers']<=10)
        self.assertTrue(1<=b.S['max_tests']<=500)
        self.assertTrue(all(x.startswith('https://') for x in b.S['light']+b.S['heavy']))
