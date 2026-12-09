class Config:
    SECRET_KEY = 'secret_key_here'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///data.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    DEBUG = True
    ADMIN_USERNAME = 'admin'
    ADMIN_PASSWORD = 'password'
