from flask_wtf import FlaskForm
from wtforms import (StringField, PasswordField, TextAreaField, FloatField,
                     FileField, IntegerField, SubmitField)
from wtforms.validators import DataRequired, Length, EqualTo, Optional, NumberRange


class RegisterForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=32)])
    email = StringField("Email", validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(min=10, max=128)])
    confirm = PasswordField("Confirm Password",
                            validators=[DataRequired(), EqualTo("password")])


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(max=64)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])


class ProfileForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(min=3, max=32)])
    email = StringField("Email", validators=[DataRequired(), Length(max=254)])
    new_password = PasswordField("New Password (leave blank to keep)",
                                 validators=[Optional(), Length(min=10, max=128)])
    confirm_password = PasswordField("Confirm New Password",
                                     validators=[Optional(), EqualTo("new_password")])


class CommentForm(FlaskForm):
    content = TextAreaField("Comment", validators=[DataRequired(), Length(max=2000)])


class ProductForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired(), Length(max=120)])
    description = TextAreaField("Description", validators=[Optional(), Length(max=4000)])
    price = FloatField("Price", validators=[DataRequired(), NumberRange(min=0, max=100000)])
    image = FileField("Product Image (optional)")
    submit = SubmitField("Save")


class AddToCartForm(FlaskForm):
    quantity = IntegerField("Quantity", validators=[DataRequired(), NumberRange(min=1, max=99)])
    submit = SubmitField("Add to Cart")


class CheckoutForm(FlaskForm):
    shipping_name = StringField("Full Name", validators=[DataRequired(), Length(max=120)])
    shipping_address = StringField("Shipping Address", validators=[DataRequired(), Length(max=500)])
    card_number = StringField("Card Number", validators=[DataRequired(), Length(min=12, max=19)])
    card_expiry = StringField("Expiry (MM/YY)", validators=[DataRequired(), Length(min=4, max=7)])
    card_cvv = PasswordField("CVV", validators=[DataRequired(), Length(min=3, max=4)])
    submit = SubmitField("Pay Now")


class RemoveCommentForm(FlaskForm):
    pass
