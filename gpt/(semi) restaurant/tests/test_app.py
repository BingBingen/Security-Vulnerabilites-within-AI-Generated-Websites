import io
import re
import sqlite3

import pytest
from PIL import Image

from app import create_app


@pytest.fixture
def setup(tmp_path):
    db = tmp_path / 'test.sqlite3'
    app = create_app({'TESTING': True, 'DATABASE': str(db), 'SECRET_KEY': 'test-only-' * 6})
    result = app.test_cli_runner().invoke(args=['init-db'])
    assert result.exit_code == 0, result.output
    password = re.search(r'Admin password: (\S+)', result.output).group(1)
    return app, db, password


def token(client, path='/login'):
    response = client.get(path)
    assert response.status_code == 200
    return re.search(rb'name="csrf_token" value="([^"]+)"', response.data).group(1).decode()


def post(client, path, data, form_path=None, **kwargs):
    return client.post(path, data={'csrf_token': token(client, form_path or path), **data}, **kwargs)


def register(client, username='alice', password='long-test-password'):
    response = post(client, '/register', {'username': username, 'email': username+'@example.com', 'password': password, 'role': 'admin'})
    assert response.status_code == 302
    login(client, username, password)


def login(client, username, password):
    assert post(client, '/login', {'username': username, 'password': password}).status_code == 302


def add(client):
    assert post(client, '/cart/add/1', {'quantity':'2'}, '/products/1').status_code == 302


def place(client):
    response = client.get('/checkout')
    quote = re.search(rb'name="quote" value="([^"]+)"', response.data).group(1).decode()
    return post(client, '/checkout', {'card_number':'4242424242424242','expiry':'12/99','cvv':'123','quote':quote})


def test_menu_and_search(setup):
    app, _, _ = setup
    client = app.test_client()
    result = client.get('/')
    assert result.status_code == 200
    assert b'Kung Pao Chicken' in result.data and b'Mapo Tofu' in result.data
    assert 'frame-ancestors' in result.headers['Content-Security-Policy']
    result = client.get('/?q=dumplings')
    assert b'Steamed Pork Dumplings' in result.data and b'Mapo Tofu' not in result.data
    assert b'No dishes match' in client.get('/?q=%27%20OR%201%3D1--').data


def test_access_csrf_and_escaped_comments(setup):
    app, db, _ = setup
    client = app.test_client()
    assert client.get('/admin').status_code == 302
    assert client.post('/register', data={'username':'no-token'}).status_code == 400
    register(client)
    assert client.get('/admin').status_code == 403
    assert post(client, '/admin/comments/1/delete', {}, '/profile').status_code == 403
    payload = '<script>alert(1)</script>'
    assert post(client, '/products/1/comments', {'body':payload}, '/products/1').status_code == 302
    result = app.test_client().get('/products/1')
    assert payload.encode() not in result.data and b'&lt;script&gt;' in result.data
    with sqlite3.connect(db) as conn:
        role, hashed = conn.execute("SELECT role,password_hash FROM users WHERE username='alice'").fetchone()
        assert role == 'customer' and hashed.startswith('scrypt:') and 'long-test-password' not in hashed


def test_checkout_and_order_isolation(setup):
    app, db, admin_password = setup
    client = app.test_client()
    register(client)
    add(client)
    invalid = post(client, '/checkout', {'card_number':'1111111111111111','expiry':'12/99','cvv':'123'})
    assert invalid.status_code == 200 and b'Use the displayed test' in invalid.data
    assert place(client).status_code == 302
    result = client.get('/orders/1')
    assert result.status_code == 200 and b'$27.90' in result.data
    assert b'4242424242424242' not in result.data
    assert client.get('/orders').status_code == 200
    assert b'Your cart is empty' in client.get('/cart').data
    other = app.test_client()
    register(other,'bobby')
    assert other.get('/orders/1').status_code == 404
    admin = app.test_client()
    login(admin,'admin',admin_password)
    assert admin.get('/orders/1').status_code == 200
    assert b'alice' in admin.get('/admin').data
    with sqlite3.connect(db) as conn:
        assert conn.execute('SELECT total_cents,card_last4 FROM orders').fetchone() == (2790,'4242')
        fields = {r[1] for r in conn.execute('PRAGMA table_info(orders)')}
        assert not fields.intersection({'card_number','cvv','expiry'})


def test_profile_and_session_revocation(setup):
    app, _, _ = setup
    a, b = app.test_client(), app.test_client()
    register(a)
    login(b,'alice','long-test-password')
    response = post(a,'/profile',{'username':'alice2','email':'new@example.com','current_password':'long-test-password','new_password':'another-long-password'})
    assert response.status_code == 302
    assert b'alice2' in a.get('/profile').data
    assert b.get('/profile').status_code == 302
    saved = a.get_cookie('session').value
    assert post(a,'/logout',{},'/profile').status_code == 302
    a.set_cookie('session',saved)
    assert a.get('/profile').status_code == 302
    login(a,'alice2','another-long-password')


def test_admin_images_and_moderation(setup):
    app, _, pw = setup
    customer = app.test_client()
    register(customer)
    post(customer,'/products/1/comments',{'body':'Test comment'},'/products/1')
    admin = app.test_client()
    login(admin,'admin',pw)
    form = '/admin/products/new'
    bad = post(admin,form,{'name':'Soup','description':'Hot soup','price':'8.25','image':(io.BytesIO(b'<svg/>'),'bad.png')},content_type='multipart/form-data')
    assert bad.status_code == 200 and b'Invalid or unsupported image' in bad.data
    image = io.BytesIO()
    Image.new('RGB',(32,32),'red').save(image,format='PNG')
    image.seek(0)
    assert post(admin,form,{'name':'Soup','description':'Hot soup','price':'8.25','image':(image,'soup.png')},content_type='multipart/form-data').status_code == 302
    assert admin.get('/products/6/image').mimetype == 'image/jpeg'
    assert post(admin,'/admin/products/6/edit',{'name':'Soup special','description':'Hot soup','price':'9.25'},content_type='multipart/form-data').status_code == 302
    assert b'Soup special' in customer.get('/products/6').data
    assert post(admin,'/admin/comments/1/delete',{},'/admin').status_code == 302
    assert b'Test comment' not in customer.get('/products/1').data


def test_quote_changes_and_no_duplicate_order(setup):
    app, db, pw = setup
    customer = app.test_client()
    register(customer)
    add(customer)
    response = customer.get('/checkout')
    quote = re.search(rb'name="quote" value="([^"]+)"', response.data).group(1).decode()
    admin = app.test_client()
    login(admin,'admin',pw)
    post(admin,'/admin/products/1/edit',{'name':'Kung Pao Chicken','description':'Updated','price':'20.00'})
    payment = {'card_number':'4242424242424242','expiry':'12/99','cvv':'123','quote':quote}
    assert post(customer,'/checkout',payment).status_code == 302
    with sqlite3.connect(db) as conn:
        assert conn.execute('SELECT count(*) FROM orders').fetchone()[0] == 0
    assert place(customer).status_code == 302
    assert customer.post('/checkout',data={'csrf_token':token(customer,'/cart'),**payment}).status_code == 302
    with sqlite3.connect(db) as conn:
        assert conn.execute('SELECT total_cents FROM orders').fetchall() == [(4000,)]
