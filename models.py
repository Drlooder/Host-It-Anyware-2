from database import db
import uuid

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Integer, default=0, nullable=False)
    uuid_4 = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))

class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    path = db.Column(db.String(500), nullable=False)
    owner_id = db.Column(db.Integer,db.ForeignKey("user.id"),nullable=False)