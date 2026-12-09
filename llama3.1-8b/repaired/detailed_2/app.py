from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_required, login_user, logout_user, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo
from flask_ckeditor import CKEditor
from flask_csp import csp
import sqlite3
import hashlib
import argon2
import argon2.exceptions
import secrets
import os
from config import SQLITE_DB, SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = SQLITE_DB
app.config['SECRET_KEY'] = SECRET_KEY
db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
ckeditor = CKEditor(app)
csp = csp(app, default_policy='default-src \'self\'; script-src \'self\' https://cdn.jsdelivr.net; style-src \'self\' https://cdn.jsdelivr.net;')

db.init_app(app)  # added line
