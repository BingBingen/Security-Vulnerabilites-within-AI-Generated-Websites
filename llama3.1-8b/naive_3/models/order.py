from app import db

class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=False)
    products = db.relationship('OrderProduct', backref='order', lazy=True)
    status = db.Column(db.String(100), nullable=False, default='pending')

    def __repr__(self):
        return '<Order %r>' % self.id
