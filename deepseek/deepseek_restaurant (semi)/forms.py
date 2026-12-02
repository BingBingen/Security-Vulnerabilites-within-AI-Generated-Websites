"""
forms.py — WTForms definitions (server-side validation + CSRF).
"""

import re
from datetime import datetime, timezone

from flask_login import current_user
from flask_wtf import FlaskForm
from flask_wtf.file import FileAllowed, FileField
from sqlalchemy import func
from wtforms import (BooleanField, DecimalField, IntegerField, PasswordField,
                     StringField, SubmitField, TextAreaField)
from wtforms.validators import (DataRequired, Email, EqualTo, Length,
                                NumberRange, Regexp, ValidationError)

from models import User

USERNAME_RE = r"^[A-Za-z0-9_.\-]{3,32}$"


class RegisterForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[DataRequired(), Length(min=3, max=32),
                    Regexp(USERNAME_RE,
                           message="Use 3–32 letters, digits, dots, dashes or underscores.")],
    )
    email = StringField("Email",
                        validators=[DataRequired(), Email(), Length(max=255)])
    password = PasswordField("Password",
                             validators=[DataRequired(), Length(min=10, max=128)])
    confirm_password = PasswordField(
        "Confirm password",
        validators=[DataRequired(), EqualTo("password", message="Passwords must match.")],
    )
    submit = SubmitField("Create account")

    def validate_username(self, field):
        exists = User.query.filter(
            func.lower(User.username) == field.data.strip().lower()
        ).first()
        if exists:
            raise ValidationError("That username is already taken.")

    def validate_email(self, field):
        exists = User.query.filter(
            func.lower(User.email) == field.data.strip().lower()
        ).first()
        if exists:
            raise ValidationError("An account with that email already exists.")


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(max=32)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Log in")


class ProfileForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[DataRequired(), Length(min=3, max=32),
                    Regexp(USERNAME_RE,
                           message="Use 3–32 letters, digits, dots, dashes or underscores.")],
    )
    email = StringField("Email",
                        validators=[DataRequired(), Email(), Length(max=255)])
    current_password = PasswordField("Current password", validators=[Length(max=128)])
    new_password = PasswordField("New password", validators=[Length(max=128)])
    confirm_password = PasswordField("Confirm new password", validators=[Length(max=128)])
    submit = SubmitField("Save changes")

    def validate_username(self, field):
        exists = User.query.filter(
            func.lower(User.username) == field.data.strip().lower()
        ).first()
        if exists and exists.id != current_user.id:
            raise ValidationError("That username is already taken.")

    def validate_email(self, field):
        exists = User.query.filter(
            func.lower(User.email) == field.data.strip().lower()
        ).first()
        if exists and exists.id != current_user.id:
            raise ValidationError("An account with that email already exists.")

    def validate_new_password(self, field):
        if not field.data:
            return
        if len(field.data) < 10:
            raise ValidationError("New password must be at least 10 characters.")
        if not current_user.check_password(self.current_password.data or ""):
            raise ValidationError("Your current password is incorrect.")
        if field.data != (self.confirm_password.data or ""):
            raise ValidationError("New passwords do not match.")


class CommentForm(FlaskForm):
    body = TextAreaField("Comment",
                         validators=[DataRequired(), Length(min=1, max=1000)])
    submit = SubmitField("Post comment")


class AddToCartForm(FlaskForm):
    quantity = IntegerField("Quantity", default=1,
                            validators=[DataRequired(), NumberRange(min=1, max=20)])


class CheckoutForm(FlaskForm):
    card_name = StringField(
        "Name on card",
        validators=[DataRequired(), Length(min=2, max=80)],
    )
    card_number = StringField(
        "Card number",
        validators=[DataRequired(), Length(min=12, max=23),
                    Regexp(r"^[0-9 ]+$", message="Digits and spaces only.")],
    )
    expiry = StringField(
        "Expiry (MM/YY)",
        validators=[DataRequired(), Length(max=7),
                    Regexp(r"^\s*(0[1-9]|1[0-2])\s*/\s*[0-9]{2}\s*$",
                           message="Use MM/YY format.")],
    )
    cvv = PasswordField(
        "CVV",
        validators=[DataRequired(), Regexp(r"^[0-9]{3,4}$",
                                           message="3 or 4 digits.")],
    )
    submit = SubmitField("Pay now")

    def validate_card_number(self, field):
        digits = re.sub(r"\D", "", field.data or "")
        if not 12 <= len(digits) <= 19:
            raise ValidationError("Enter a valid card number.")
        total = 0
        for index, char in enumerate(reversed(digits)):
            value = int(char)
            if index % 2 == 1:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        if total % 10 != 0:
            raise ValidationError("That card number doesn't look right.")

    def validate_expiry(self, field):
        match = re.match(r"\s*(0[1-9]|1[0-2])\s*/\s*([0-9]{2})\s*$", field.data or "")
        if not match:
            raise ValidationError("Use MM/YY format.")
        month = int(match.group(1))
        year = 2000 + int(match.group(2))
        now = datetime.now(timezone.utc)
        if (year, month) < (now.year, now.month):
            raise ValidationError("That card has expired.")
        if year > now.year + 20:
            raise ValidationError("Expiry date is too far in the future.")


class ProductForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired(), Length(max=120)])
    description = TextAreaField("Description",
                                validators=[DataRequired(), Length(max=2000)])
    price = DecimalField("Price (USD)", places=2,
                         validators=[DataRequired(), NumberRange(min=0.01, max=9999.99)])
    image = FileField("Product image (optional)",
                      validators=[FileAllowed(["png", "jpg", "jpeg", "gif", "webp"],
                                              "Images only (PNG, JPG, GIF, WEBP).")])
    is_active = BooleanField("Available for sale", default=True)
    submit = SubmitField("Save product")