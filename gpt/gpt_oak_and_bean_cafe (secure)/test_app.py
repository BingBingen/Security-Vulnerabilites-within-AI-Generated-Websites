import re, tempfile, unittest
from pathlib import Path
import app as cafe

class CafeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.old=cafe.DB; cafe.DB=Path(self.tmp.name)/'test.sqlite3'
        cafe.app.config['TESTING']=True
        with cafe.app.app_context():
            cafe.db().executescript(Path(cafe.__file__).with_name('schema.sql').read_text())
        self.c=cafe.app.test_client()
    def tearDown(self):
        cafe.DB=self.old; self.tmp.cleanup()
    def get(self,path): return self.c.get(path,base_url='https://localhost')
    def post(self,path,data,form=None):
        r=self.get(form or path); data['csrf']=re.search(rb'name="csrf" value="([^"]+)"',r.data).group(1).decode()
        return self.c.post(path,data=data,base_url='https://localhost')
    def test_workflow(self):
        self.assertIn(b'Espresso',self.get('/').data)
        self.assertEqual(self.post('/register',dict(username='alice',email='alice@example.test',password='a long test password')).status_code,302)
        self.assertEqual(self.post('/login',dict(username='alice',password='a long test password')).status_code,302)
        self.assertEqual(self.get('/admin').status_code,403)
        self.assertEqual(self.post('/product/1',dict(body='<script>alert(1)</script>')).status_code,302)
        self.assertIn(b'&lt;script&gt;',self.get('/product/1').data)
        self.assertEqual(self.post('/cart/1',{},'/product/1').status_code,302)
        r=self.post('/checkout',dict(card='4242424242424242',expiry='12/30',cvv='123'))
        self.assertEqual(r.status_code,302); self.assertIn(b'confirmed',self.get(r.location).data)
        self.assertEqual(self.c.post('/logout',base_url='https://localhost').status_code,403)
        self.assertEqual(self.post('/logout',{},'/').status_code,302)
        self.assertEqual(self.get('/orders').status_code,302)
    def test_headers(self):
        r=self.get('/'); self.assertIn('Content-Security-Policy',r.headers); self.assertEqual(r.headers['Cache-Control'],'no-store'); self.assertIn('Secure',r.headers['Set-Cookie'])
