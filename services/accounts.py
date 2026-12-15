from hashlib import sha256
from secrets import compare_digest, token_urlsafe
from time import time

from flask import abort, g, request, session
from sqlalchemy import text
from sqlalchemy.orm import joinedload

from database import db
from models import AuditLog, LoginBucket, LoginSession, Setting, User


SESSION_SECONDS = 12 * 60 * 60
PRESENCE_SECONDS = 120
LOGIN_WINDOW = 15 * 60


def token_hash(token):
    return sha256(token.encode("utf-8")).hexdigest()


def setting(name, default=None):
    row = db.session.get(Setting, name, populate_existing=True)
    return row.value if row else default


def save_setting(name, value):
    db.session.merge(Setting(name=name, value=value))


def audit(actor, action, target):
    db.session.add(AuditLog(
        timestamp=int(time()), actor=actor, action=action, target=str(target)
    ))


def current_login():
    token = session.get("login")
    if not isinstance(token, str):
        return None
    return db.session.execute(
        db.select(LoginSession)
        .options(joinedload(LoginSession.user, innerjoin=True))
        .where(LoginSession.token_hash == token_hash(token), LoginSession.expires_at > int(time()))
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def load_login():
    login = current_login()
    g.login = login
    g.user = login.user if login else None
    if login is None:
        if "login" in session:
            session.clear()
        return
    now = int(time())
    if login.last_seen <= now - 30:
        db.session.execute(
            db.update(LoginSession)
            .where(LoginSession.token_hash == login.token_hash, LoginSession.last_seen < now)
            .values(last_seen=now, address=request.remote_addr)
        )
        db.session.commit()


def start_login(user, expected_hash):
    user_id = user.id
    # Serialize issuing a new session with revoking sessions and deleting users.
    db.session.rollback()
    db.session.execute(text("BEGIN IMMEDIATE"))
    account = db.session.get(User, user_id, populate_existing=True)
    if account is None or account.password_hash != expected_hash:
        db.session.rollback()
        return False
    now = int(time())
    token = token_urlsafe(32)
    db.session.execute(db.delete(LoginSession).where(LoginSession.expires_at <= now))
    db.session.add(LoginSession(
        token_hash=token_hash(token), user_id=account.id,
        expires_at=now + SESSION_SECONDS, last_seen=now, address=request.remote_addr
    ))
    db.session.commit()
    session.clear()
    session.permanent = True
    session["login"] = token
    return True


def end_login():
    token = session.get("login")
    if isinstance(token, str):
        db.session.execute(db.delete(LoginSession).where(LoginSession.token_hash == token_hash(token)))
        db.session.commit()
    session.clear()


def revoke_logins(user_id):
    return db.session.execute(db.delete(LoginSession).where(LoginSession.user_id == user_id)).rowcount


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = token_urlsafe(32)
    return session["csrf"]


def verify_csrf():
    expected = session.get("csrf", "")
    supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
    if (
        not expected or not supplied or not supplied.isascii()
        or not compare_digest(expected, supplied)
    ):
        abort(400, "This form expired or could not be verified. Reload the page and try again.")


def reserve_login_attempt(username):
    ip = request.remote_addr
    return reserve_attempt([
        (token_hash(f"ip:{ip}"), 30),
        (token_hash(f"login:{ip}:{username.casefold()}"), 5),
    ])


def reserve_share_attempt(share_id):
    ip = request.remote_addr
    return reserve_attempt([
        (token_hash(f"shares-ip:{ip}"), 30),
        (token_hash(f"share:{share_id}:{ip}"), 5),
    ])


def reserve_attempt(limits):
    now = int(time())
    # The write transaction makes parallel submissions count against the same limit.
    db.session.rollback()
    db.session.execute(text("BEGIN IMMEDIATE"))
    db.session.execute(db.delete(LoginBucket).where(LoginBucket.expires_at <= now))
    buckets = [(db.session.get(LoginBucket, key), key, limit) for key, limit in limits]
    waits = [bucket.expires_at - now for bucket, _, limit in buckets if bucket and bucket.attempts >= limit]
    if not waits:
        for bucket, key, _ in buckets:
            if bucket:
                bucket.attempts += 1
            else:
                db.session.add(LoginBucket(key=key, attempts=1, expires_at=now + LOGIN_WINDOW))
    db.session.commit()
    return max(waits, default=0)
