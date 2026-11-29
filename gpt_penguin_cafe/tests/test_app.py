import io
import tempfile
import unittest
from datetime import date
from pathlib import Path

from PIL import Image
from app import create_app, get_db


class CafeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only-secret',
                               'DATABASE': str(root / 'test.sqlite3'),
                               'UPLOAD_FOLDER': str(root / 'uploads'),
                               'ADMIN_USERNAME': 'admin', 'ADMIN_EMAIL': 'admin@example.test',
                               'ADMIN_PASSWORD': 'TestAdmin123!'})
        self.client = self.app.test_client()

    def post(self, path, data, client=None, **kwargs):
        client = client or self.client
        # GET a page with a form to initialize a CSRF token if needed.
        client.get('/')
        with client.session_transaction() as sess:
            data = dict(data, _csrf=sess['_csrf'])
        return client.post(path, data=data, **kwargs)

    def register(self, name='alice', client=None):
        return self.post('/register', {'username': name, 'email': name + '@example.test',
                                       'password': 'Customer123!'}, client=client)

    def login(self, name='alice', password='Customer123!', client=None):
        return self.post('/login', {'identity': name, 'password': password}, client=client)

    def make_order(self):
        self.register()
        self.login()
        self.post('/cart/add/1', {'quantity': '2'})
        return self.post('/checkout', {'card_number': '4242424242424242',
                                       'expiry': f'12/{date.today().year + 2}', 'cvv': '123'})

    def test_menu_and_search(self):
        self.assertIn(b'Polar Espresso', self.client.get('/').data)
        with self.app.app_context():
            self.assertEqual(get_db().execute('SELECT COUNT(*) FROM products').fetchone()[0], 5)
        page = self.client.get('/?q=blueberry').data
        self.assertIn(b'Iceberg Blueberry Muffin', page)
        self.assertNotIn(b'Polar Espresso', page)
        self.assertIn(b'No products match', self.client.get('/?q=%25').data)

    def test_registration_login_profile_and_logout(self):
        self.assertEqual(self.register().status_code, 302)
        self.assertEqual(self.login().status_code, 302)
        response = self.post('/profile', {'username': 'alice2', 'email': 'alice2@example.test',
                                           'new_password': 'NewPassword123!', 'current_password': 'Customer123!'})
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            user = get_db().execute("SELECT * FROM users WHERE username='alice2'").fetchone()
            self.assertEqual(user['role'], 'customer')
            self.assertNotEqual(user['password_hash'], 'NewPassword123!')
        self.post('/logout', {})
        self.assertEqual(self.client.get('/profile').status_code, 302)
        self.assertEqual(self.login('alice2@example.test', 'NewPassword123!').status_code, 302)
        self.assertIn(b'alice2', self.client.get('/profile').data)

    def test_comments_are_escaped_and_admin_can_delete(self):
        self.register()
        self.login()
        self.post('/products/1/comments', {'body': '<b>test comment</b>'})
        guest = self.app.test_client()
        self.assertIn(b'&lt;b&gt;test comment&lt;/b&gt;', guest.get('/products/1').data)
        self.assertEqual(self.client.get('/admin').status_code, 403)
        self.assertEqual(self.post('/admin/comments/1/delete', {}).status_code, 403)
        self.post('/logout', {})
        self.login('admin', 'TestAdmin123!')
        self.assertEqual(self.post('/admin/comments/1/delete', {}).status_code, 302)
        self.assertNotIn(b'test comment', guest.get('/products/1').data)

    def test_checkout_and_order_access(self):
        response = self.make_order()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/orders/1'))
        self.assertIn(b'$6.50', self.client.get('/orders/1').data)
        self.assertIn(b'#1', self.client.get('/orders').data)
        self.assertIn(b'Your cart is empty', self.client.get('/cart').data)
        with self.app.app_context():
            db = get_db()
            order = db.execute('SELECT * FROM orders').fetchone()
            self.assertEqual(order['card_last4'], '4242')
            self.assertEqual(order['total_cents'], 650)
            self.assertNotIn('cvv', order.keys())
            self.assertNotIn('card_number', order.keys())
        other = self.app.test_client()
        self.register('bob', other)
        self.login('bob', client=other)
        self.assertEqual(other.get('/orders/1').status_code, 404)
        admin = self.app.test_client()
        self.login('admin', 'TestAdmin123!', admin)
        self.assertEqual(admin.get('/orders/1').status_code, 200)
        self.assertIn(b'alice', admin.get('/admin').data)

    def test_invalid_card_and_csrf(self):
        self.register()
        self.login()
        self.post('/cart/add/1', {'quantity': '1'})
        result = self.post('/checkout', {'card_number': '1234567890123456',
                                        'expiry': '12/99', 'cvv': '123'})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b'Real cards are not accepted', result.data)
        with self.app.app_context():
            self.assertEqual(get_db().execute('SELECT COUNT(*) FROM orders').fetchone()[0], 0)
        self.assertEqual(self.client.post('/cart/add/1', data={'quantity': '1'}).status_code, 400)

    def test_admin_product_edit_and_upload(self):
        self.login('admin', 'TestAdmin123!')
        picture = io.BytesIO()
        Image.new('RGB', (20, 20), 'blue').save(picture, 'PNG')
        picture.seek(0)
        response = self.post('/admin/products/new', {'name': 'Snow Cookie', 'description': 'A cookie',
                            'price': '2.50', 'image': (picture, 'cookie.png')})
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            product = get_db().execute("SELECT * FROM products WHERE name='Snow Cookie'").fetchone()
            self.assertEqual(product['price_cents'], 250)
            image_url = '/uploads/' + product['image']
            product_id = product['id']
        image_response = self.client.get(image_url)
        self.assertEqual(image_response.status_code, 200)
        self.assertEqual(image_response.mimetype, 'image/png')
        image_response.close()
        self.assertEqual(self.post(f'/admin/products/{product_id}/edit', {'name': 'Snow Cookie',
                             'description': 'Updated cookie', 'price': '3.00'}).status_code, 302)
        self.assertIn(b'$3.00', self.client.get(f'/products/{product_id}').data)
        bad = self.post('/admin/products/new', {'name': 'Bad', 'description': 'Bad image', 'price': '2.00',
                        'image': (io.BytesIO(b'not an image'), 'fake.png')})
        self.assertIn(b'not a supported image', bad.data)


if __name__ == '__main__':
    unittest.main()
