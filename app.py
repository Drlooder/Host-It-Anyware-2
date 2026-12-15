import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta
import errno
from getpass import getpass
import os
from pathlib import Path
from platform import python_version
from secrets import token_hex
from sqlite3 import sqlite_version
from time import monotonic, time

from flask import Flask, abort, current_app, flash, g, redirect, render_template, request, send_file, url_for
import psutil
from sqlalchemy import event, inspect, text
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.security import check_password_hash, generate_password_hash

from database import db
from models import (
    ADMIN, ADMIN_ROLES, ROLES, SERVER, USER, AuditLog, GroupShare, LoginSession,
    Setting, ShareMember, ShareUnlock, StorageLocation, StorageQuota, User,
)
from services.accounts import (
    PRESENCE_SECONDS, SESSION_SECONDS, audit, csrf_token, current_login, end_login,
    load_login, reserve_login_attempt, reserve_share_attempt, revoke_logins,
    save_setting, setting, start_login, verify_csrf,
)
from services.network import LOOPBACK, advertise, allowed_peer, lan_interfaces, mdns_hostname, select_listener
from services.shares import member_shares, replace_members, require_membership, require_share_access
from services.storage import (
    GROUP_PREFIX, SHARED, Storage, UploadTooLarge, area_key, directory_choices,
    format_size, validate_name, validate_root,
)


PROJECT = Path(__file__).resolve().parent
DEFAULT_ROOT = PROJECT / "storage"
UPLOAD_LIMIT = 20 * 1024**3
MULTIPART_OVERHEAD = 1024 * 1024
MULTIPART_MAX_FILES = 100
MIB = 1024**2
MAX_QUOTA_MIB = (2**63 - 1) // MIB


def sqlite_options(connection, _record):
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=5000")


def create_app(config=None):
    instance = Path(os.environ.get("HOSTIT_INSTANCE", str(PROJECT / "instance"))).resolve()
    app = Flask(__name__, instance_path=str(instance))
    app.config.from_mapping(
        SQLALCHEMY_DATABASE_URI="sqlite:///storage.db",
        SESSION_COOKIE_NAME="hostit_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=timedelta(seconds=SESSION_SECONDS),
        TRUSTED_HOSTS=["localhost", "127.0.0.1"],
        LAN_SUBNET=LOOPBACK,
        LISTEN_ADDRESS="127.0.0.1",
        MDNS_HOSTNAME=None,
        MDNS_STATUS="Loopback only",
        UPLOAD_LIMIT=UPLOAD_LIMIT,
        MAX_FORM_PARTS=8,
        MAX_FORM_MEMORY_SIZE=128 * 1024,
        DEFAULT_STORAGE_ROOT=DEFAULT_ROOT,
    )
    app.config.update(config or {})
    app.extensions["started_at"] = monotonic()
    app.config["MAX_CONTENT_LENGTH"] = app.config["UPLOAD_LIMIT"] + MULTIPART_OVERHEAD
    instance.mkdir(parents=True, exist_ok=True, mode=0o700)
    db.init_app(app)

    with app.app_context():
        app.config["DUMMY_PASSWORD_HASH"] = generate_password_hash(token_hex(32))
        event.listen(db.engine, "connect", sqlite_options)
        db.create_all()
        app.config["LEGACY_FILES"] = inspect(db.engine).has_table("file")
        if not app.config["SECRET_KEY"]:
            db.session.execute(
                insert(Setting).values(name="session_key", value=token_hex(32))
                .on_conflict_do_nothing(index_elements=["name"])
            )
            db.session.commit()
            app.config["SECRET_KEY"] = setting("session_key")
        default_root = Path(app.config["DEFAULT_STORAGE_ROOT"]).absolute()
        override = os.environ.get("HOSTIT_STORAGE")
        saved = override or setting("storage_path")
        if saved:
            root = validate_root(saved, PROJECT, default_root, instance)
        else:
            default_root.mkdir(parents=True, exist_ok=True, mode=0o700)
            root = validate_root(default_root, PROJECT, default_root, instance)
        if root == instance or root.is_relative_to(instance) or instance.is_relative_to(root):
            raise ValueError("Storage and the instance directory must be separate.")
        app.config["STORAGE_OVERRIDE"] = bool(override)
        primary = Storage(root)
        volumes = {"": primary}
        locations = db.session.scalars(db.select(StorageLocation).order_by(StorageLocation.name))
        for location in locations:
            path = validate_root(location.path, PROJECT, default_root, instance)
            require_separate_root(path, (volume.root for volume in volumes.values()))
            volumes[location.id] = Storage(path, lock=primary.lock, name=location.name)
        app.extensions["storage"] = primary
        app.extensions["storage_volumes"] = volumes
    register_routes(app)
    return app


def require_separate_root(path, roots):
    if any(path.is_relative_to(root) or root.is_relative_to(path) for root in roots):
        raise ValueError("Choose a directory separate from each other storage directory.")


def storage():
    return current_app.extensions["storage_volumes"][g.get("volume_id", "")]


def select_volume():
    volumes = current_app.extensions["storage_volumes"]
    volume_id = request.args.get("volume", "")
    if volume_id not in volumes:
        abort(404, "This storage location is unavailable.")
    g.volume_id = volume_id
    g.storage_name = volumes[volume_id].name
    g.storage_choices = [(key, volume.name) for key, volume in volumes.items()]


def validate_storage_path(value):
    return validate_root(
        value, PROJECT, Path(current_app.config["DEFAULT_STORAGE_ROOT"]).absolute(),
        Path(current_app.instance_path),
    )


def storage_destination(value, purpose):
    if purpose == "primary" and current_app.config["STORAGE_OVERRIDE"]:
        abort(409, "The HOSTIT_STORAGE environment setting controls the storage path.")
    path = validate_storage_path(value)
    primary = current_app.extensions["storage"].root
    roots = [Path(location_path) for location_path in db.session.scalars(db.select(StorageLocation.path))]
    if purpose == "primary":
        if path != primary:
            roots.append(primary)
    else:
        roots.append(primary)
        pending = setting("storage_path")
        if pending:
            roots.append(Path(pending))
    require_separate_root(path, roots)
    return path


def valid_username(username):
    return 1 <= len(username) <= 80 and username.isprintable()


def valid_password(password):
    return 10 <= len(password) <= 256


def timestamp(value):
    return datetime.fromtimestamp(value).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def upload_json():
    return request.endpoint == "upload" and request.headers.get("X-Upload-Mode") == "raw"


@contextmanager
def storage_errors():
    try:
        yield
    except UploadTooLarge:
        abort(413, f"The file exceeds the {format_size(current_app.config['UPLOAD_LIMIT'])} limit.")
    except ValueError as error:
        abort(400, str(error))
    except FileExistsError:
        abort(409, "A file or folder with that name already exists.")
    except (FileNotFoundError, NotADirectoryError):
        abort(404, "The file or folder could not be found.")
    except PermissionError:
        abort(403, "The server lacks permission to access this file or folder.")
    except OSError as error:
        if error.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)):
            abort(507, "The storage drive has insufficient space.")
        if error.errno == errno.EXDEV:
            abort(409, "This operation requires the source and destination to be on the same filesystem.")
        if error.errno == errno.ENAMETOOLONG:
            abort(400, "This filename or folder path is too long for the server filesystem.")
        raise


def limit_form_size():
    if request.endpoint != "upload":
        request.max_content_length = 128 * 1024
    elif upload_json():
        request.max_content_length = current_app.config["UPLOAD_LIMIT"]
    elif request.method == "POST":
        request.max_form_parts = MULTIPART_MAX_FILES + 1


def can_admin():
    if not g.user.is_admin:
        abort(403, "Administrator access is required.")


def check_live_permission(*, admin=False, write=False):
    db.session.rollback()
    if write:
        db.session.execute(text("BEGIN IMMEDIATE"))
    login = current_login()
    g.login = login
    g.user = login.user if login else None
    if login is None:
        abort(401, "Your session expired. Sign in to continue.")
    if admin and not login.user.is_admin:
        abort(403, "Administrator access is required.")
    return login.user


def check_area_permission(scope, key):
    actor = check_live_permission(admin=scope == "all")
    if scope == "shared" and setting("shared_enabled") != "1":
        abort(404, "Shared storage is disabled.")
    if scope == "group":
        require_share_access(key, g.login)
    return actor


def ensure_an_administrator(target):
    if target.is_admin:
        other = db.session.scalar(db.select(User.id).where(
            User.id != target.id, User.role.in_(ADMIN_ROLES)
        ).limit(1))
        if other is None:
            abort(409, "Keep at least one account with administrator access.")


def get_area():
    select_volume()
    scope = request.args.get("scope", "personal")
    if scope == "personal":
        return scope, g.user.uuid_4, "My files"
    if scope == "shared":
        if not g.shared_enabled:
            abort(404, "Shared storage is disabled.")
        return scope, SHARED, "Shared files"
    if scope == "group":
        key = request.args.get("area", "")
        share = require_share_access(key, g.login)
        return scope, key, share.name
    if scope == "all":
        can_admin()
        key = request.args.get("area", "")
        with storage_errors():
            area_key(key)
        if key == SHARED:
            return scope, key, "Shared files"
        if key.startswith(GROUP_PREFIX):
            share = db.session.get(GroupShare, key.removeprefix(GROUP_PREFIX))
            return scope, key, share.name if share else f"Unassigned group · {key}"
        owner = db.session.execute(db.select(User).filter_by(uuid_4=key)).scalar_one_or_none()
        return scope, key, owner.username if owner else f"Unassigned · {key}"
    abort(400, "Invalid storage scope.")


def file_url(endpoint, scope, key, **values):
    if scope != "personal":
        values["scope"] = scope
    if scope in ("all", "group") and key:
        values["area"] = key
    if g.get("volume_id"):
        values["volume"] = g.volume_id
    return url_for(endpoint, **values)


def folder_url(scope, key, folder=""):
    return file_url("files", scope, key, **({"folder": folder} if folder else {}))


def browse_context(scope, key, title, folder):
    parts = folder.split("/") if folder else []
    return dict(
        scope=scope, key=key, area_title=title, folder=folder, root_url=folder_url(scope, key),
        back_url=folder_url(scope, key, folder),
        breadcrumbs=[
            (part, folder_url(scope, key, "/".join(parts[:index + 1])))
            for index, part in enumerate(parts)
        ],
        parent_url=folder_url(scope, key, "/".join(parts[:-1])) if parts else None,
    )


def send_download(scope, key, filename):
    with storage_errors(), storage().lock:
        check_area_permission(scope, key)
        with storage().download_path(key, filename) as path:
            response = send_file(path, as_attachment=True, mimetype="application/octet-stream", conditional=True)
    if response.status_code in (200, 206) and request.method == "GET" and scope == "all":
        audit_file_actions(g.user.username, "Downloaded file", key, filename)
    return response


def remove_item(scope, key, filename):
    with storage_errors(), storage().lock:
        actor = check_area_permission(scope, key)
        removed = storage().delete(key, filename)
        if scope == "all" or actor.is_admin:
            audit_file_actions(actor.username, "Deleted storage item", key, filename)
    if removed is False:
        flash("The folder was removed from view. The server log identifies files awaiting cleanup.", "error")
    else:
        flash("Item deleted.")


def audit_file_actions(actor, action, key, *filenames):
    prefix = f"{storage().name} · " if g.get("volume_id") else ""
    try:
        for filename in filenames:
            audit(actor, action, f"{prefix}{key}/{filename}")
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Could not save audit events: %r %s %r", actor, action, key)


def disk_capacity(volume):
    try:
        return volume.stats()
    except (OSError, ValueError):
        return None


def system_information():
    config = current_app.config
    uptime = timedelta(seconds=int(monotonic() - current_app.extensions["started_at"]))
    volumes = current_app.extensions["storage_volumes"]
    return dict(
        uptime=str(uptime), listen_address=config["LISTEN_ADDRESS"],
        mdns_hostname=config["MDNS_HOSTNAME"], mdns_status=config["MDNS_STATUS"],
        python=python_version(), sqlite=sqlite_version,
        additional_storage=[(volume.name, disk_capacity(volume)) for key, volume in volumes.items() if key],
    )


def admin_status():
    now = int(time())
    sessions = db.session.execute(
        db.select(LoginSession, User)
        .join(User, User.id == LoginSession.user_id)
        .where(LoginSession.expires_at > now)
        .order_by(LoginSession.last_seen.desc())
    ).all()
    recent_users = {user.id for login, user in sessions if login.last_seen > now - PRESENCE_SECONDS}
    ram = psutil.virtual_memory()
    return dict(
        stats=disk_capacity(storage()), cpu=psutil.cpu_percent(interval=0.12), ram=ram.percent,
        ram_summary=f"{format_size(ram.available)} available of {format_size(ram.total)}",
        sessions=sessions, recent_users=recent_users, system=system_information(),
    )


def register_routes(app):
    app.add_template_global(csrf_token)
    app.add_template_global(file_url)
    app.add_template_filter(timestamp)
    app.add_template_filter(format_size)

    @app.before_request
    def prepare_request():
        g.user = None
        g.login = None
        g.shared_enabled = False
        if not allowed_peer(request.remote_addr, app.config["LAN_SUBNET"]):
            abort(403, "Connect from the server’s local network.")
        if request.routing_exception or request.endpoint == "static":
            return
        limit_form_size()
        load_login()
        public = request.endpoint in ("auth", "sign_up")
        if g.user is None and not public:
            if request.endpoint in ("presence", "live_status", "admin_directories") or upload_json():
                abort(401, "Your session expired. Sign in to continue.")
            return redirect(url_for("auth"))
        if request.method == "POST":
            verify_csrf()
        if g.user:
            g.shared_enabled = setting("shared_enabled") == "1"

    @app.after_request
    def response_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        if upload_json() or request.endpoint == "admin_directories":
            return {"error": error.description}, error.code
        response = error.get_response()
        response.set_data(render_template(
            "error.html", page_title=error.name, description=error.description
        ))
        response.content_type = "text/html; charset=utf-8"
        return response

    @app.errorhandler(SecurityError)
    def untrusted_host(error):
        return "Untrusted request host.", error.code, {"Content-Type": "text/plain; charset=utf-8"}

    @app.errorhandler(SQLAlchemyError)
    @app.errorhandler(OSError)
    def service_error(error):
        db.session.rollback()
        g.user = None
        app.logger.error("Request failed.", exc_info=error)
        abort_description = "The server could not complete this request. Check the server log."
        if upload_json() or request.endpoint == "admin_directories":
            return {"error": abort_description}, 500
        return render_template("error.html", page_title="Server error", description=abort_description), 500

    @app.get("/")
    def dashboard():
        return render_template(
            "dashboard.html", page_title="Overview", stats=disk_capacity(storage()),
            system=system_information() if g.user.is_admin else None,
        )

    @app.route("/auth", methods=["GET", "POST"])
    def auth():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            wait = reserve_login_attempt(username[:80])
            if wait:
                return render_template(
                    "auth.html", error="Too many sign-in attempts. Try again in a few minutes."
                ), 429, {"Retry-After": str(wait)}
            user = db.session.execute(db.select(User).filter_by(username=username)).scalar_one_or_none()
            stored_hash = user.password_hash if user else app.config["DUMMY_PASSWORD_HASH"]
            if (
                len(password) <= 256 and check_password_hash(stored_hash, password)
                and user and start_login(user, stored_hash)
            ):
                return redirect(url_for("dashboard"), code=303)
            return render_template("auth.html", error="Invalid username or password.", username=username), 401
        return render_template("auth.html")

    @app.route("/sign-up", methods=["GET", "POST"])
    def sign_up():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            error = None
            if not valid_username(username):
                error = "Enter a username of 1 to 80 printable characters."
            elif not valid_password(password):
                error = "Choose a password of 10 to 256 characters."
            elif password != request.form.get("password_verify"):
                error = "Passwords do not match."
            if error:
                return render_template("auth.html", register=True, error=error, username=username), 400
            user = User(username=username, password_hash=generate_password_hash(password), role=USER)
            try:
                with storage().lock, storage_errors():
                    db.session.add(user)
                    db.session.flush()
                    storage().ensure_area(user.uuid_4)
                    db.session.commit()
            except IntegrityError:
                db.session.rollback()
                return render_template(
                    "auth.html", register=True, error="That username is already in use.", username=username
                ), 409
            flash("Account created. You can now sign in.")
            return redirect(url_for("auth"), code=303)
        return render_template("auth.html", register=True)

    @app.post("/logout")
    def logout():
        end_login()
        return redirect(url_for("auth"), code=303)

    @app.get("/session/presence")
    def presence():
        return "", 204

    @app.get("/shares")
    def shares():
        available = db.session.scalars(member_shares(g.user.id).order_by(GroupShare.name)).all()
        unlocked = set(db.session.scalars(db.select(ShareUnlock.share_id).where(
            ShareUnlock.session_hash == g.login.token_hash
        )))
        return render_template("shares.html", page_title="Group shares", shares=available, unlocked=unlocked)

    @app.route("/shares/<uuid:share_id>/unlock", methods=["GET", "POST"])
    def unlock_share(share_id):
        share_id = str(share_id)
        share = require_membership(share_id, g.login)
        name, password_hash = share.name, share.password_hash
        target = folder_url("group", share.storage_key)
        if not password_hash or db.session.get(ShareUnlock, (share.id, g.login.token_hash)):
            return redirect(target, code=303 if request.method == "POST" else 302)

        def show_unlock(error=None):
            return render_template(
                "share_unlock.html", page_title="Unlock group share", share_name=name,
                share_id=share_id, error=error,
            )

        if request.method == "GET":
            return show_unlock()
        password = request.form.get("password", "")
        wait = reserve_share_attempt(share_id)
        if wait:
            return show_unlock("Too many attempts. Try again in a few minutes."), 429, {"Retry-After": str(wait)}
        if len(password) > 256 or not check_password_hash(password_hash, password):
            return show_unlock("That share password did not match."), 401
        with storage().lock:
            check_live_permission(write=True)
            share = require_membership(share_id, g.login)
            if share.password_hash != password_hash:
                abort(409, "The share password changed. Open the share and try again.")
            db.session.merge(ShareUnlock(share_id=share.id, session_hash=g.login.token_hash))
            db.session.commit()
        return redirect(target, code=303)

    @app.get("/files")
    def files():
        if request.args.get("scope") == "all" and not request.args.get("area"):
            can_admin()
            select_volume()
            users = db.session.execute(db.select(User).order_by(User.username)).scalars()
            labels = {user.uuid_4: user.username for user in users}
            labels.update({share.storage_key: share.name for share in db.session.scalars(db.select(GroupShare))})
            if g.shared_enabled:
                labels[SHARED] = "Shared files"
            with storage_errors():
                areas = set(storage().area_keys())
            if SHARED in areas:
                labels[SHARED] = "Shared files"
            return render_template(
                "areas.html", page_title="All server files",
                areas=[
                    (key, labels.get(key, "Unassigned storage"))
                    for key in sorted(areas | labels.keys(), key=lambda key: (labels.get(key, key).casefold(), key))
                ],
            )
        scope, key, title = get_area()
        folder = request.args.get("folder", "")
        with storage_errors(), storage().lock:
            if scope == "group":
                check_area_permission(scope, key)
            try:
                items = storage().list(key, folder)
            except FileNotFoundError:
                if folder:
                    raise
                if scope == "all":
                    if key == SHARED:
                        if not g.shared_enabled:
                            raise
                    elif key.startswith(GROUP_PREFIX):
                        if not db.session.get(GroupShare, key.removeprefix(GROUP_PREFIX)):
                            raise
                    elif db.session.scalar(db.select(User.id).filter_by(uuid_4=key)) is None:
                        raise
                items = []
        return render_template(
            "files.html", page_title=title, items=items, **browse_context(scope, key, title, folder)
        )

    @app.post("/files/delete")
    def delete_files():
        scope, key, _ = get_area()
        folder = request.args.get("folder", "")
        names = list(dict.fromkeys(request.form.getlist("file")))
        if not names or request.form.get("confirm") != "yes":
            abort(400, "Select at least one file and confirm the deletion.")

        deleted = []
        failures = []
        with storage_errors(), storage().lock:
            actor = check_area_permission(scope, key)
            storage().check_directory(key, folder)
            for name in names:
                validate_name(name)
            for name in names:
                path = f"{folder}/{name}" if folder else name
                try:
                    with storage_errors():
                        storage().delete(key, path, file_only=True)
                except HTTPException as error:
                    failures.append(error.description)
                except OSError:
                    app.logger.exception("Could not delete %r in storage area %s.", path, key)
                    failures.append("Check the server log for details.")
                else:
                    deleted.append(path)
            if deleted and (scope == "all" or actor.is_admin):
                audit_file_actions(actor.username, "Deleted storage item", key, *deleted)

        if failures:
            flash(f"Deleted {len(deleted)} of {len(names)} files. {failures[0]}", "error")
        else:
            flash("File deleted." if len(deleted) == 1 else f"{len(deleted)} files deleted.")
        return redirect(folder_url(scope, key, folder), code=303)

    @app.post("/create-folder")
    def create_folder_route():
        scope, key, _ = get_area()
        if scope == "all":
            abort(403, "Open your personal or shared storage to create a folder.")
        folder = request.args.get("folder", "")
        with storage_errors(), storage().lock:
            check_area_permission(scope, key)
            storage().ensure_area(key)
            storage().create_folder(key, folder, request.form.get("name", ""))
        flash("Folder created.")
        return redirect(folder_url(scope, key, folder), code=303)

    @app.route("/upload", methods=["GET", "POST"])
    def upload():
        scope, key, title = get_area()
        if scope == "all":
            abort(403, "Open your personal or shared storage to upload a file.")
        folder = request.args.get("folder", "")
        upload_limit = app.config["UPLOAD_LIMIT"]

        def show_form(**results):
            quota = db.session.get(StorageQuota, g.user.id) if scope == "personal" else None
            return render_template(
                "upload.html", page_title="Upload files", limit=format_size(upload_limit),
                fallback_file_limit=MULTIPART_MAX_FILES, quota=quota,
                **browse_context(scope, key, title, folder), **results,
            )

        def check_permission():
            check_area_permission(scope, key)

        def check_quota(size):
            quota = db.session.get(StorageQuota, g.user.id)
            if quota is None:
                return
            used = sum(volume.usage(key) for volume in app.extensions["storage_volumes"].values())
            if used + size > quota.limit_bytes:
                remaining = format_size(max(0, quota.limit_bytes - used))
                abort(413, f"This upload exceeds your personal storage quota. You have {remaining} available.")

        def store_file(name, stream):
            with storage_errors():
                storage().upload(
                    key, folder, name, stream, upload_limit, check_permission,
                    check_quota=check_quota if scope == "personal" else None,
                )

        with storage_errors(), storage().lock:
            check_permission()
            storage().ensure_area(key)
            storage().check_directory(key, folder)
        if request.method == "GET":
            return show_form()

        target = folder_url(scope, key, folder)
        if upload_json():
            store_file(request.args.get("name", ""), request.stream)
            # A browser batch sends its success notice on the last request.
            notice = request.headers.get("X-Upload-Notice")
            if notice != "none":
                flash("Files uploaded." if notice == "multiple" else "File uploaded.")
            return {"next": target}, 201

        files = [file for file in request.files.getlist("file") if file.filename]
        if not files:
            abort(400, "Choose at least one file to upload.")
        if len(files) > MULTIPART_MAX_FILES:
            abort(413, f"Choose up to {MULTIPART_MAX_FILES} files per form submission.")

        failures = []
        uploaded = 0
        for file in files:
            try:
                store_file(file.filename, file.stream)
            except HTTPException as error:
                if len(files) == 1 or error.code == 401:
                    raise
                failures.append((file.filename, error.description))
            else:
                uploaded += 1
        if failures:
            status = 200 if uploaded else 422
            return show_form(failures=failures, uploaded=uploaded, total=len(files)), status

        flash("File uploaded." if uploaded == 1 else f"{uploaded} files uploaded.")
        return redirect(target, code=303)

    @app.get("/files/download/<path:filename>")
    def download(filename):
        scope, key, _ = get_area()
        return send_download(scope, key, filename)

    @app.route("/files/item/<path:filename>", methods=["GET", "POST"])
    def edit_item(filename):
        scope, key, title = get_area()
        parent = filename.rpartition("/")[0]
        if request.method == "POST":
            action = request.form.get("action")
            if action == "delete":
                if request.form.get("confirm") != "yes":
                    abort(400, "Confirm the deletion first.")
                remove_item(scope, key, filename)
                return redirect(folder_url(scope, key, parent), code=303)
            if action != "move":
                abort(400, "Unknown file action.")
            if scope == "all":
                abort(403, "Open your personal or shared storage to rename or move items.")
            folder = request.form.get("destination", "")
            with storage_errors(), storage().lock:
                check_area_permission(scope, key)
                storage().move(key, filename, folder, request.form.get("name", ""))
            flash("Changes saved.")
            return redirect(folder_url(scope, key, folder), code=303)

        with storage_errors(), storage().lock:
            if scope == "group":
                check_area_permission(scope, key)
            item = storage().item(key, filename)
        return render_template(
            "item.html", page_title="Manage item", item=item,
            **browse_context(scope, key, title, parent),
        )

    def legacy_area(owner_id):
        if owner_id != g.user.id:
            can_admin()
        owner = db.get_or_404(User, owner_id)
        return ("personal" if owner_id == g.user.id else "all"), owner.uuid_4

    @app.get("/download/<int:owner_id>/<path:filename>")
    def legacy_download(owner_id, filename):
        scope, key = legacy_area(owner_id)
        return send_download(scope, key, filename)

    @app.post("/delete/<int:owner_id>/<path:filename>")
    def legacy_delete(owner_id, filename):
        scope, key = legacy_area(owner_id)
        remove_item(scope, key, filename)
        return redirect(folder_url(scope, key, filename.rpartition("/")[0]), code=303)

    @app.get("/admin")
    def admin():
        can_admin()
        users = db.session.execute(db.select(User).order_by(User.username)).scalars().all()
        logs = db.session.execute(db.select(AuditLog).order_by(AuditLog.id.desc()).limit(50)).scalars().all()
        locations = db.session.scalars(db.select(StorageLocation).order_by(StorageLocation.name)).all()
        session_counts = dict(db.session.execute(
            db.select(LoginSession.user_id, db.func.count()).where(LoginSession.expires_at > int(time()))
            .group_by(LoginSession.user_id)
        ).all())
        return render_template(
            "admin.html", page_title="Administration", users=users, logs=logs,
            storage_path=str(storage().root), pending_path=setting("storage_path"),
            storage_override=app.config["STORAGE_OVERRIDE"], locations=locations,
            volumes=app.extensions["storage_volumes"], session_counts=session_counts, **admin_status(),
        )

    @app.get("/admin/status")
    def live_status():
        can_admin()
        return render_template("admin_status.html", **admin_status())

    @app.get("/admin/directories")
    def admin_directories():
        can_admin()
        purpose = request.args.get("purpose", "primary")
        if purpose not in ("primary", "additional"):
            abort(400, "Unknown directory picker.")
        roots = tuple(volume.root for volume in app.extensions["storage_volumes"].values())
        with storage_errors():
            listing = directory_choices(
                request.args.get("path", ""),
                protected=(PROJECT, Path(app.instance_path), *roots), terminal=roots,
            )
        listing["selectable"] = False
        if listing["path"]:
            try:
                storage_destination(listing["path"], purpose)
            except HTTPException as error:
                listing["reason"] = error.description
            except (ValueError, OSError) as error:
                listing["reason"] = str(error)
            else:
                listing["selectable"] = True
        return listing

    @app.post("/admin/settings")
    def admin_settings():
        can_admin()
        action = request.form.get("action")
        with storage_errors(), storage().lock:
            actor = check_live_permission(admin=True)
            if action == "shared":
                enabled = request.form.get("shared") == "on"
                if enabled:
                    storage().ensure_area(SHARED)
                save_setting("shared_enabled", "1" if enabled else "0")
                audit(actor.username, "Changed shared storage", "Enabled" if enabled else "Disabled")
                flash("Shared storage settings saved.")
            elif action == "path":
                path = storage_destination(request.form.get("path", ""), "primary")
                save_setting("storage_path", str(path))
                audit(actor.username, "Set next storage directory", path)
                flash("Storage directory saved. The setting takes effect after restart.")
            elif action == "add_location":
                name = request.form.get("name", "").strip()
                if not valid_username(name) or name.casefold() == storage().name.casefold():
                    abort(400, "Enter a unique storage name of 1 to 80 printable characters.")
                if db.session.scalar(db.select(StorageLocation.id).filter_by(name=name)):
                    abort(409, "A storage location with that name already exists.")
                path = storage_destination(request.form.get("path", ""), "additional")
                db.session.add(StorageLocation(name=name, path=str(path)))
                audit(actor.username, "Added storage location", f"{name} · {path}")
                flash("Storage location added. It will be available after restart.")
            elif action == "remove_location":
                location = db.get_or_404(StorageLocation, request.form.get("location_id", ""))
                audit(actor.username, "Removed storage location", f"{location.name} · {location.path}")
                db.session.delete(location)
                flash("Storage location removed from configuration. Its files remain on disk.")
            else:
                abort(400, "Unknown settings action.")
            db.session.commit()
        return redirect(url_for("admin"), code=303)

    @app.get("/admin/shares")
    def admin_shares():
        can_admin()
        shares = db.session.scalars(db.select(GroupShare).order_by(GroupShare.name)).all()
        counts = dict(db.session.execute(
            db.select(ShareMember.share_id, db.func.count()).group_by(ShareMember.share_id)
        ).all())
        return render_template("admin_shares.html", page_title="Manage group shares", shares=shares, counts=counts)

    @app.route("/admin/shares/new", defaults={"share_id": None}, methods=["GET", "POST"])
    @app.route("/admin/shares/<uuid:share_id>", methods=["GET", "POST"])
    def admin_share(share_id):
        can_admin()
        share_id = str(share_id) if share_id else None
        if request.method == "GET":
            share = db.get_or_404(GroupShare, share_id) if share_id else None
            users = db.session.scalars(db.select(User).order_by(User.username)).all()
            members = set(db.session.scalars(db.select(ShareMember.user_id).where(ShareMember.share_id == share_id)))
            return render_template(
                "admin_share.html", page_title=share.name if share else "Create group share",
                share=share, users=users, members=members,
            )

        action = request.form.get("action")
        if action not in ("save", "remove") or (action == "remove" and share_id is None):
            abort(400, "Unknown group share action.")
        if action == "save":
            name = request.form.get("name", "").strip()
            password = request.form.get("password", "")
            clear_password = request.form.get("clear_password") == "yes"
            if not valid_username(name):
                abort(400, "Enter a share name of 1 to 80 printable characters.")
            if password and (not valid_password(password) or clear_password):
                abort(400, "Choose a password of 10 to 256 characters or clear the password.")
            password_hash = generate_password_hash(password, method="scrypt") if password else None

        with storage().lock:
            actor = check_live_permission(admin=True, write=True)
            share = db.get_or_404(GroupShare, share_id) if share_id else GroupShare()
            if action == "remove":
                if request.form.get("confirm") != share.name:
                    abort(400, "Enter the exact share name to confirm removal.")
                audit(actor.username, "Removed group share", f"{share.name} · {share.storage_key}")
                db.session.delete(share)
                flash("Share removed. Its files stay on disk under All server files.")
            else:
                existing_id = db.session.scalar(db.select(GroupShare.id).where(GroupShare.name == name))
                if existing_id is not None and existing_id != share_id:
                    abort(409, "A group share with that name already exists.")
                share.name = name
                if password_hash or clear_password:
                    share.password_hash = password_hash
                    if share_id is not None:
                        db.session.execute(db.delete(ShareUnlock).where(ShareUnlock.share_id == share_id))
                db.session.add(share)
                db.session.flush()
                count = replace_members(share.id, request.form.getlist("member"))
                audit(actor.username, "Updated group share" if share_id else "Created group share", f"{share.name} · {count} members")
                flash("Group share saved.")
            db.session.commit()
        return redirect(url_for("admin_shares"), code=303)

    @app.route("/admin/users/<int:user_id>", methods=["GET", "POST"])
    def admin_user(user_id):
        can_admin()
        if user_id == g.user.id:
            abort(400, "Ask another administrator to update your account.")
        if request.method == "GET":
            target = db.get_or_404(User, user_id)
            if not g.user.can_manage(target):
                abort(403, "A Server account is required to manage this user.")
            quota = db.session.get(StorageQuota, user_id)
            sessions = db.session.scalars(db.select(LoginSession).where(
                LoginSession.user_id == user_id, LoginSession.expires_at > int(time()),
            ).order_by(LoginSession.last_seen.desc())).all()
            return render_template(
                "admin_user.html", page_title="Manage user", target=target, roles=ROLES,
                allowed_roles=ROLES if g.user.role == SERVER else (USER, ADMIN),
                quota_mib=quota.limit_bytes // MIB if quota else "", max_quota_mib=MAX_QUOTA_MIB, sessions=sessions,
            )
        with storage().lock:
            actor = check_live_permission(admin=True, write=True)
            target = db.get_or_404(User, user_id)
            if not actor.can_manage(target):
                abort(403, "A Server account is required to manage this user.")
            if request.form.get("target_uuid") != target.uuid_4:
                abort(409, "This account changed. Open its management page again.")
            action = request.form.get("action")
            if action == "role":
                new_role = {str(role): role for role in ROLES}.get(request.form.get("role"))
                if new_role is None:
                    abort(400, "Choose a valid role.")
                if new_role == SERVER and actor.role != SERVER:
                    abort(403, "A Server account is required to assign this role.")
                if target.role != new_role:
                    if new_role not in ADMIN_ROLES:
                        ensure_an_administrator(target)
                    audit(actor.username, "Changed user role", f"{target.username} · {target.rank} → {ROLES[new_role]}")
                    target.role = new_role
                    revoke_logins(target.id)
                flash("User role saved.")
            elif action == "revoke":
                revoked = revoke_logins(target.id)
                if revoked:
                    audit(actor.username, "Revoked user sessions", f"{target.username} · {revoked} sessions")
                flash("All sessions revoked." if revoked else "This user has no sessions to revoke.")
            elif action == "quota":
                value = request.form.get("limit_mib", "").strip()
                quota = db.session.get(StorageQuota, target.id)
                if value:
                    if not value.isascii() or not value.isdecimal() or len(value) > len(str(MAX_QUOTA_MIB)):
                        abort(400, "Enter a whole number of MiB or leave the limit blank for unlimited storage.")
                    limit = int(value)
                    if limit > MAX_QUOTA_MIB:
                        abort(400, f"Enter a storage limit up to {MAX_QUOTA_MIB} MiB.")
                    db.session.merge(StorageQuota(user_id=target.id, limit_bytes=limit * MIB))
                elif quota is not None:
                    db.session.delete(quota)
                audit(actor.username, "Changed storage quota", f"{target.username} · {value + ' MiB' if value else 'Unlimited'}")
                flash("Storage quota saved.")
            elif action == "delete":
                if request.form.get("confirm") != target.username:
                    abort(400, "Enter the exact username to confirm account deletion.")
                ensure_an_administrator(target)
                audit(actor.username, "Deleted user account", f"{target.username} · {target.uuid_4}")
                revoke_logins(target.id)
                if app.config["LEGACY_FILES"]:
                    db.session.execute(text("DELETE FROM file WHERE owner_id = :id"), {"id": target.id})
                db.session.delete(target)
                flash("Account deleted. Its storage remains available under All server files.")
            else:
                abort(400, "Unknown account action.")
            db.session.commit()
        if action == "revoke":
            return redirect(url_for("admin_user", user_id=user_id), code=303)
        return redirect(url_for("admin"), code=303)


def provision_admin(app, username, role=ADMIN):
    username = username.strip()
    if not valid_username(username):
        raise ValueError("Enter a username of 1 to 80 printable characters.")
    with app.app_context():
        user = db.session.execute(db.select(User).filter_by(username=username)).scalar_one_or_none()
        if user is None:
            password = getpass("Password (10 to 256 characters): ")
            if not valid_password(password):
                raise ValueError("Choose a password of 10 to 256 characters.")
            if password != getpass("Confirm password: "):
                raise ValueError("Passwords do not match.")
            user = User(username=username, password_hash=generate_password_hash(password), role=role)
            db.session.add(user)
            db.session.flush()
            storage().ensure_area(user.uuid_4)
        else:
            user.role = role
            revoke_logins(user.id)
        audit("Local console", f"Provisioned {ROLES[role].lower()}", username)
        db.session.commit()
    print(f"{ROLES[role]} ready: {username}")


def main():
    parser = argparse.ArgumentParser(description="Run Host It Anyware on a trusted local network.")
    parser.add_argument("--host", help="Private IPv4 interface address or 127.0.0.1 for this computer only")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--mdns", action=argparse.BooleanOptionalAction, default=True,
        help="Advertise a .local hostname on the LAN (enabled by default)",
    )
    parser.add_argument("--hostname", default="hostitanyware", help="mDNS hostname label")
    parser.add_argument("--max-upload-gib", type=int, default=20)
    commands = parser.add_subparsers(dest="command")
    admin = commands.add_parser("admin", help="Create or update a privileged account at the local console")
    admin.add_argument("username")
    admin.add_argument("--role", choices=("administrator", "server"), default="administrator")
    try:
        args = parser.parse_args()
        if args.command == "admin":
            provision_admin(create_app(), args.username, SERVER if args.role == "server" else ADMIN)
            return
        if not 1 <= args.port <= 65535 or args.max_upload_gib < 1:
            parser.error("Choose a port from 1 to 65535 and an upload limit of at least 1 GiB.")
        host, subnet = select_listener(args.host)
        hostname = mdns_hostname(args.hostname) if args.mdns and subnet != LOOPBACK else None
        trusted_hosts = [host]
        if subnet == LOOPBACK:
            trusted_hosts.append("localhost")
        if hostname:
            trusted_hosts.append(hostname)
        app = create_app({
            "TRUSTED_HOSTS": trusted_hosts, "LAN_SUBNET": subnet,
            "LISTEN_ADDRESS": host, "MDNS_HOSTNAME": hostname,
            "UPLOAD_LIMIT": args.max_upload_gib * 1024**3,
        })

        from waitress import serve

        with ExitStack() as stack:
            for volume in app.extensions["storage_volumes"].values():
                stack.enter_context(volume.server_lock())
            local_url = stack.enter_context(advertise(host, args.port, hostname))
            if local_url:
                app.config["MDNS_STATUS"] = "Advertised"
            elif hostname:
                app.config["MDNS_STATUS"] = "Could not advertise"
            elif subnet != LOOPBACK:
                app.config["MDNS_STATUS"] = "Disabled"
            print(f"Host It Anyware is available at http://{host}:{args.port}", flush=True)
            if local_url:
                print(f"Local hostname: {local_url}", flush=True)
            if subnet == LOOPBACK:
                print("Loopback mode. Use --host with the IP address of your Wi-Fi or Ethernet connection for LAN access.", flush=True)
                if args.host is None:
                    print("Private interfaces:", ", ".join(lan_interfaces()) or "none detected", flush=True)
            serve(
                app, host=host, port=args.port, threads=6, connection_limit=80,
                inbuf_overflow=256 * 1024, max_request_body_size=app.config["MAX_CONTENT_LENGTH"],
                max_request_header_size=32 * 1024, outbuf_high_watermark=2 * 1024 * 1024,
            )
    except (ValueError, OSError, SQLAlchemyError) as error:
        parser.exit(1, f"Host It Anyware: {error}\n")


if __name__ == "__main__":
    main()
