from flask import abort

from database import db
from models import GroupShare, LoginSession, ShareMember, ShareUnlock, User
from services.storage import GROUP_PREFIX, area_key


def member_shares(user_id):
    return db.select(GroupShare).join(ShareMember).where(ShareMember.user_id == user_id)


def require_membership(share_id, login):
    share = db.session.scalar(member_shares(login.user_id).where(GroupShare.id == share_id))
    if share is None:
        abort(404, "This group share is unavailable.")
    return share


def require_share_access(key, login):
    try:
        area_key(key)
    except ValueError:
        abort(404, "This group share is unavailable.")
    if not key.startswith(GROUP_PREFIX):
        abort(404, "This group share is unavailable.")
    share = require_membership(key.removeprefix(GROUP_PREFIX), login)
    if share.password_hash and db.session.get(ShareUnlock, (share.id, login.token_hash)) is None:
        abort(403, "Unlock this space from Group shares to access its files.")
    return share


def replace_members(share_id, user_uuids):
    wanted = set(user_uuids)
    if wanted:
        users = db.session.execute(db.select(User.id, User.uuid_4).where(User.uuid_4.in_(wanted))).all()
        if wanted != {user.uuid_4 for user in users}:
            abort(400, "Select registered users from the member list.")
        wanted_ids = {user.id for user in users}
    else:
        wanted_ids = set()
    current = set(db.session.scalars(db.select(ShareMember.user_id).where(ShareMember.share_id == share_id)))
    removed = current - wanted_ids
    if removed:
        removed_sessions = db.select(LoginSession.token_hash).where(LoginSession.user_id.in_(removed))
        db.session.execute(db.delete(ShareUnlock).where(
            ShareUnlock.share_id == share_id, ShareUnlock.session_hash.in_(removed_sessions)
        ))
        db.session.execute(db.delete(ShareMember).where(
            ShareMember.share_id == share_id, ShareMember.user_id.in_(removed)
        ))
    db.session.add_all(ShareMember(share_id=share_id, user_id=user_id) for user_id in wanted_ids - current)
    return len(wanted_ids)
