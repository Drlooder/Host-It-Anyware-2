from uuid import uuid4

from database import db
from services.storage import GROUP_PREFIX


USER = 0
ADMIN = 1
SERVER = 2
ROLES = {USER: "User", ADMIN: "Administrator", SERVER: "Server"}
ADMIN_ROLES = (ADMIN, SERVER)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Integer, default=USER, nullable=False)
    uuid_4 = db.Column(db.String(36), unique=True, nullable=False, default=lambda: str(uuid4()))

    @property
    def rank(self):
        return ROLES.get(self.role, ROLES[USER])

    @property
    def is_admin(self):
        return self.role in ADMIN_ROLES

    def can_manage(self, target):
        return self.is_admin and self.id != target.id and (self.role == SERVER or target.role != SERVER)


class StorageQuota(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), primary_key=True)
    limit_bytes = db.Column(db.BigInteger, nullable=False)


class StorageLocation(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid4()))
    name = db.Column(db.String(80, collation="NOCASE"), unique=True, nullable=False)
    path = db.Column(db.Text, unique=True, nullable=False)


class GroupShare(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid4()))
    name = db.Column(db.String(80, collation="NOCASE"), unique=True, nullable=False)
    password_hash = db.Column(db.String(255))

    @property
    def storage_key(self):
        return f"{GROUP_PREFIX}{self.id}"


class ShareMember(db.Model):
    share_id = db.Column(db.String(36), db.ForeignKey("group_share.id", ondelete="CASCADE"), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), primary_key=True, index=True)


class LoginSession(db.Model):
    token_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True)
    expires_at = db.Column(db.Integer, nullable=False, index=True)
    last_seen = db.Column(db.Integer, nullable=False)
    address = db.Column(db.String(45), nullable=False)
    user = db.relationship(User)


class ShareUnlock(db.Model):
    share_id = db.Column(db.String(36), db.ForeignKey("group_share.id", ondelete="CASCADE"), primary_key=True)
    session_hash = db.Column(
        db.String(64), db.ForeignKey("login_session.token_hash", ondelete="CASCADE"), primary_key=True, index=True
    )


class LoginBucket(db.Model):
    key = db.Column(db.String(64), primary_key=True)
    attempts = db.Column(db.Integer, nullable=False)
    expires_at = db.Column(db.Integer, nullable=False, index=True)


class Setting(db.Model):
    name = db.Column(db.String(40), primary_key=True)
    value = db.Column(db.Text, nullable=False)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.Integer, nullable=False)
    actor = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(60), nullable=False)
    target = db.Column(db.Text, nullable=False)
