import io
import json
import re
import secrets
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet
from PIL import Image
from app import create_app, db, email_fields, password_hasher, ROOT

BASE = 'https://localhost'

class ShopTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        (self.path/'secrets.json').write_text(json.dumps({'secret_key':secrets.token_hex(32), 'lookup_key':secrets.token_hex(32), 'encryption_key':Fernet.generate_key().decode()}))
        self.app = create_app(self.path, {'TESTING':True})
        self.password = secrets.token_urlsafe(18)
        with self.app.app_context():
            conn=db()
            conn.executescript((ROOT/'schema.sql').read_text())
            with conn:
                conn.execute('INSERT INTO products(name,description,price_cents) VALUES(?,?,?)',('Notebook','A lined notebook',1299))
                for name,role in [('owner','admin'),('alice','customer'),('bob','customer')]:
                    enc,lookup=email_fields(name+'@example.invalid')
                    conn.execute('INSERT INTO users(username,email_cipher,email_lookup,password_hash,role) VALUES(?,?,?,?,?)',(name,enc,lookup,password_hasher.hash(self.password),role))
        self.client=self.app.test_client()

    def get(self,path,client=None):
        return (client or self.client).get(path,base_url=BASE)

    def post(self,path,data=None,client=None,csrf=True):
        c=client or self.client
        data=dict(data or {})
        if csrf:
            response=self.get('/',c)
            token=re.search(rb'name="csrf_token" value="([^"]+)"',response.data)
            if not token:
                response=self.get('/login',c)
                token=re.search(rb'name="csrf_token" value="([^"]+)"',response.data)
            data['csrf_token']=token.group(1).decode()
        return c.post(path,data=data,base_url=BASE)

    def login(self,name,client=None,password=None):
        return self.post('/login',{'identifier':name,'password':password or self.password},client)

    def test_registration_login_search_headers(self):
        self.assertEqual(self.get('/').status_code,200)
        self.assertIn(b'Notebook',self.get('/?q=lined').data)
        self.assertNotIn(b'Notebook',self.get('/?q=absent').data)
        self.assertEqual(self.post('/register',{'username':'new_user','email':'new@example.invalid','password':self.password}).status_code,302)
        response=self.login('new@example.invalid')
        self.assertEqual(response.status_code,302)
        cookie=response.headers['Set-Cookie']
        for flag in ['Secure','HttpOnly','SameSite=Lax']:
            self.assertIn(flag,cookie)
        self.assertEqual(self.get('/profile').status_code,200)
        self.assertEqual(response.headers['X-Frame-Options'],'DENY')
        self.assertIn("script-src 'none'",response.headers['Content-Security-Policy'])
        self.assertIn('no-store',response.headers['Cache-Control'])
        self.assertIn('Strict-Transport-Security',response.headers)
        with self.app.app_context():
            row=db().execute('SELECT * FROM users WHERE username=?',('new_user',)).fetchone()
            self.assertTrue(row['password_hash'].startswith('$argon2id$'))
            self.assertNotIn('new@example.invalid',row['email_cipher'])

    def test_comment_csrf_access_and_checkout(self):
        self.login('alice')
        self.assertEqual(self.post('/products/1/comments',{'body':'x'},csrf=False).status_code,403)
        self.assertEqual(self.post('/products/1/comments',{'body':'<script>alert(1)</script>'}).status_code,302)
        html=self.get('/products/1').data
        self.assertIn(b'&lt;script&gt;',html)
        self.assertNotIn(b'<script>alert(1)</script>',html)
        self.assertEqual(self.get('/admin').status_code,403)
        self.assertEqual(self.post('/admin/comments/1/delete').status_code,403)
        self.assertEqual(self.post('/cart/1/add',{'quantity':'2'}).status_code,302)
        self.assertIn(b'$25.98',self.get('/cart').data)
        year=(datetime.now(timezone.utc).year+2)%100
        form={'card_number':'4242424242424242','expiry':f'12/{year:02d}','cvv':'123'}
        self.assertEqual(self.post('/checkout',form).status_code,302)
        self.assertEqual(self.get('/orders/1').status_code,200)
        self.assertIn(b'$25.98',self.get('/orders/1').data)
        self.assertEqual(self.post('/checkout',form).status_code,302)
        with self.app.app_context():
            self.assertEqual(db().execute('SELECT count(*) FROM orders').fetchone()[0],1)
            row=db().execute('SELECT * FROM orders').fetchone()
            self.assertEqual(row['card_last4'],'4242')
            self.assertNotIn('card_number',row.keys())
            self.assertNotIn('cvv',row.keys())
        other=self.app.test_client()
        self.login('bob',other)
        self.assertEqual(self.get('/orders/1',other).status_code,404)
        owner=self.app.test_client()
        self.login('owner',owner)
        self.assertEqual(self.get('/orders/1',owner).status_code,200)
        self.assertEqual(self.post('/admin/comments/1/delete',client=owner).status_code,302)
        self.assertNotIn(b'&lt;script&gt;',self.get('/products/1').data)

    def test_session_rotation_revocation_and_expiry(self):
        self.get('/login')
        with self.client.session_transaction(base_url=BASE) as sess:
            old_csrf=sess['csrf']
        self.login('alice')
        cookie_name=self.app.config['SESSION_COOKIE_NAME']
        original=self.client.get_cookie(cookie_name,domain='localhost').value
        with self.client.session_transaction(base_url=BASE) as sess:
            self.assertNotEqual(sess['csrf'],old_csrf)
        self.post('/logout')
        replay=self.app.test_client()
        replay.set_cookie(cookie_name,original,domain='localhost')
        self.assertEqual(self.get('/profile',replay).status_code,302)
        self.login('alice')
        other=self.app.test_client()
        self.login('alice',other)
        new_password=secrets.token_urlsafe(18)
        self.assertEqual(self.post('/profile',{'username':'alice2','email':'alice2@example.invalid','current_password':self.password,'password':new_password}).status_code,302)
        self.assertEqual(self.get('/profile',other).status_code,302)
        self.assertIn(b'alice2',self.get('/profile').data)
        with self.app.app_context():
            with db() as conn:
                conn.execute('UPDATE auth_sessions SET expires_at=0')
        self.assertEqual(self.get('/profile').status_code,302)

    def test_rate_limit_and_sql_injection(self):
        for _ in range(5):
            self.assertEqual(self.login("' OR 1=1 --",password='wrong').status_code,200)
        self.assertEqual(self.login("' OR 1=1 --",password='wrong').status_code,429)
        with self.app.app_context():
            rows=db().execute('SELECT * FROM audit_events').fetchall()
            self.assertEqual(len(rows),5)
            self.assertNotIn('wrong',repr([tuple(r) for r in rows]))

    def test_admin_upload_and_edit(self):
        self.login('owner')
        image=Image.new('RGB',(20,20),'red')
        exif=Image.Exif(); exif[270]='private-metadata-marker'
        buf=io.BytesIO(); image.save(buf,format='JPEG',exif=exif); buf.seek(0)
        response=self.post('/admin/products/new',{'name':'Pencil','description':'A pencil','price':'3.99','image':(buf,'../../danger.jpg')})
        self.assertEqual(response.status_code,302)
        response=self.get('/products/2/image')
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.mimetype,'image/jpeg')
        self.assertNotIn(b'private-metadata-marker',response.data)
        response=self.post('/admin/products/2/edit',{'name':'Pencil set','description':'Updated','price':'4.99'})
        self.assertEqual(response.status_code,302)
        self.assertIn(b'Pencil set',self.get('/products/2').data)
        self.assertEqual(self.post('/admin/products/new',{'name':'Bad','description':'Bad','price':'1','image':(io.BytesIO(b'<svg/>'),'bad.png')}).status_code,200)
        self.assertEqual(self.get('/products/3').status_code,404)

if __name__=='__main__':
    unittest.main()
