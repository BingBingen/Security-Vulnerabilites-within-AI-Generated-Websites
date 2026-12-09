import os
basedir = os.path.abspath(os.path.dirname(__file__))

SQLITE_DB = os.path.join(basedir, 'data.db')
SECRET_KEY = 'your_secret_key_here'
ADMIN_USERNAME = 'admin'
ADMIN_PASSWORD = 'password'
