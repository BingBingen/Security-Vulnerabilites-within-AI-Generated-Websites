import os

class Config:
    SECRET_KEY = 'your_secret_key_here'  # Replace with a secure key
    SQLALCHEMY_DATABASE_URI = 'sqlite:///coffee_shop.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
