from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )

    orders = db.relationship(
        "Order", back_populates="customer", lazy=True, cascade="all, delete-orphan"
    )
    comments = db.relationship(
        "Comment", back_populates="author", lazy=True, cascade="all, delete-orphan"
    )


class Product(db.Model):
    __tablename__ = "products"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    price_cents = db.Column(db.Integer, nullable=False)
    image_filename = db.Column(db.String(255), nullable=True)
    is_available = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )

    comments = db.relationship(
        "Comment", back_populates="product", lazy=True, cascade="all, delete-orphan"
    )

    @property
    def price_display(self) -> str:
        return f"${self.price_cents / 100:.2f}"


class Comment(db.Model):
    __tablename__ = "comments"

    id = db.Column(db.Integer, primary_key=True)
    content = db.Column(db.Text, nullable=False)
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=False)

    author = db.relationship("User", back_populates="comments")
    product = db.relationship("Product", back_populates="comments")


class Order(db.Model):
    __tablename__ = "orders"

    id = db.Column(db.Integer, primary_key=True)
    order_number = db.Column(db.String(24), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    total_cents = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(30), default="Confirmed", nullable=False)

    # PCI-DSS / OWASP A02 compliant payment metadata (never store raw PAN or CVV)
    cardholder_name = db.Column(db.String(100), nullable=False)
    card_brand = db.Column(db.String(30), nullable=False)
    card_last4 = db.Column(db.String(4), nullable=False)
    card_expiry = db.Column(db.String(7), nullable=False)
    delivery_notes = db.Column(db.String(300), nullable=True)

    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False
    )

    customer = db.relationship("User", back_populates="orders")
    items = db.relationship(
        "OrderItem", back_populates="order", lazy=True, cascade="all, delete-orphan"
    )

    @property
    def total_display(self) -> str:
        return f"${self.total_cents / 100:.2f}"

    @property
    def masked_card(self) -> str:
        return f"{self.card_brand} •••• {self.card_last4}"


class OrderItem(db.Model):
    __tablename__ = "order_items"

    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("orders.id"), nullable=False)
    product_id = db.Column(
        db.Integer, db.ForeignKey("products.id", ondelete="SET NULL"), nullable=True
    )

    # Snapshot dish name and unit price at time of order
    product_name = db.Column(db.String(100), nullable=False)
    unit_price_cents = db.Column(db.Integer, nullable=False)
    quantity = db.Column(db.Integer, nullable=False)

    order = db.relationship("Order", back_populates="items")

    @property
    def subtotal_cents(self) -> int:
        return self.unit_price_cents * self.quantity

    @property
    def subtotal_display(self) -> str:
        return f"${self.subtotal_cents / 100:.2f}"

    @property
    def unit_price_display(self) -> str:
        return f"${self.unit_price_cents / 100:.2f}"