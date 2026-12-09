from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, IntegerField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, ValidationError

class LoginForm(FlaskForm):
    # ...

class RegistrationForm(FlaskForm):
    # ...

class ProductForm(FlaskForm):
    # ...

class CommentForm(FlaskForm):
    # ...

class CartForm(FlaskForm):
    # ...

class OrderForm(FlaskForm):
    # ...

class UserForm(FlaskForm):
    # ...

class AdminForm(FlaskForm):
    # ...
