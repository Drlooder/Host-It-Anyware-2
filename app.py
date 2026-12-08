import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta
import errno
from getpass import getpass
import os
from pathlib import Path
from secrets import token_hex
from time import time

from flask import (
    Flask, abort, current_app, flash, g, redirect, render_template, request,
    send_file, url_for,
)
import psutil
from sqlalchemy import event, inspect, text
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.security import check_password_hash, generate_password_hash

from database import db
from models import ADMIN, ROLES, USER, AuditLog, LoginSession, Setting, User
from services.accounts import (
    PRESENCE_SECONDS, SESSION_SECONDS, audit, csrf_token, current_login, end_login,
    load_login, reserve_login_attempt, revoke_logins, save_setting, setting,
    start_login, verify_csrf,
)
from services.network import LOOPBACK, advertise, allowed_peer, lan_interfaces, mdns_hostname, select_listener
from services.storage import SHARED, Storage, UploadTooLarge, area_key, format_size, validate_root


PROJECT = Path(__file__).resolve().parent
DEFAULT_ROOT = PROJECT / "storage"
UPLOAD_LIMIT = 20 * 1024**3
MULTIPART_OVERHEAD = 1024 * 1024
MULTIPART_MAX_FILES = 100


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
        UPLOAD_LIMIT=UPLOAD_LIMIT,
        MAX_FORM_PARTS=8,
        MAX_FORM_MEMORY_SIZE=128 * 1024,
        DEFAULT_STORAGE_ROOT=DEFAULT_ROOT,
    )
    app.config.update(config or {})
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
        app.extensions["storage"] = Storage(root)
    register_routes(app)
    return app


def storage():
    return current_app.extensions["storage"]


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


def check_live_permission(admin=False, shared=False):
    db.session.rollback()
    login = current_login()
    if login is None:
        abort(401, "Your session expired. Sign in to continue.")
    if admin and not login.user.is_admin:
        abort(403, "Administrator access is required.")
    if shared and setting("shared_enabled") != "1":
        abort(404, "Shared storage is disabled.")
    return login.user


def get_area():
    scope = request.args.get("scope", "personal")
    if scope == "personal":
        return scope, g.user.uuid_4, "My files"
    if scope == "shared":
        if not g.shared_enabled:
            abort(404, "Shared storage is disabled.")
        return scope, SHARED, "Shared files"
    if scope == "all":
        can_admin()
        key = request.args.get("area", "")
        with storage_errors():
            area_key(key)
        if key == SHARED:
            return scope, key, "Shared files"
        owner = db.session.execute(db.select(User).filter_by(uuid_4=key)).scalar_one_or_none()
        return scope, key, owner.username if owner else f"Unassigned · {key}"
    abort(400, "Invalid storage scope.")


def file_url(endpoint, scope, key, **values):
    if scope != "personal":
        values["scope"] = scope
    if scope == "all":
        values["area"] = key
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
    with storage_errors(), storage().download_path(key, filename) as path:
        response = send_file(path, as_attachment=True, mimetype="application/octet-stream", conditional=True)
    if response.status_code in (200, 206) and request.method == "GET" and scope == "all":
        audit_file_action(g.user.username, "Downloaded file", key, filename)
    return response


def remove_item(scope, key, filename):
    with storage_errors(), storage().lock:
        actor = check_live_permission(admin=scope == "all", shared=scope == "shared")
        removed = storage().delete(key, filename)
        if scope == "all" or actor.is_admin:
            audit_file_action(actor.username, "Deleted storage item", key, filename)
    if removed is False:
        flash("The folder was removed from view. The server log identifies files awaiting cleanup.", "error")
    else:
        flash("Item deleted.")


def audit_file_action(actor, action, key, filename):
    target = f"{key}/{filename}"
    try:
        audit(actor, action, target)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Could not save audit event: %r %s %r", actor, action, target)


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
        stats=storage().stats(), cpu=psutil.cpu_percent(interval=0.12), ram=ram.percent,
        ram_summary=f"{format_size(ram.available)} available of {format_size(ram.total)}",
        sessions=sessions, recent_users=recent_users,
    )


def register_routes(app):
    app.add_template_global(csrf_token)
    app.add_template_global(file_url)
    app.add_template_filter(timestamp)

    @app.before_request
    def prepare_request():
        g.user = None
        g.shared_enabled = False
        if not allowed_peer(request.remote_addr, app.config["LAN_SUBNET"]):
            abort(403, "Connect from the server’s local network.")
        if request.routing_exception or request.endpoint == "static":
            return
        limit_form_size()
        load_login()
        public = request.endpoint in ("auth", "sign_up")
        if g.user is None and not public:
            if request.endpoint in ("presence", "live_status") or upload_json():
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
        if upload_json():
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
        if upload_json():
            return {"error": abort_description}, 500
        return render_template("error.html", page_title="Server error", description=abort_description), 500

    @app.get("/")
    def dashboard():
        return render_template("dashboard.html", page_title="Overview", stats=storage().stats())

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

    @app.get("/files")
    def files():
        if request.args.get("scope") == "all" and not request.args.get("area"):
            can_admin()
            users = db.session.execute(db.select(User).order_by(User.username)).scalars()
            owners = {user.uuid_4: user.username for user in users}
            with storage_errors():
                areas = storage().area_keys()
            return render_template(
                "areas.html", page_title="All server files",
                areas=[
                    (key, "Shared files" if key == SHARED else owners.get(key, "Unassigned storage"))
                    for key in sorted(set(areas) | owners.keys(), key=lambda key: (owners.get(key, key).casefold(), key))
                ],
            )
        scope, key, title = get_area()
        folder = request.args.get("folder", "")
        with storage_errors():
            try:
                items = storage().list(key, folder)
            except FileNotFoundError:
                if folder:
                    raise
                if scope == "all":
                    owner_id = db.session.scalar(db.select(User.id).filter_by(uuid_4=key))
                    if owner_id is None:
                        raise
                items = []
        return render_template(
            "files.html", page_title=title, items=items, **browse_context(scope, key, title, folder)
        )

    @app.post("/create-folder")
    def create_folder_route():
        scope, key, _ = get_area()
        if scope == "all":
            abort(403, "Open your personal or shared storage to create a folder.")
        folder = request.args.get("folder", "")
        with storage_errors(), storage().lock:
            check_live_permission(shared=scope == "shared")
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
            return render_template(
                "upload.html", page_title="Upload files", limit=format_size(upload_limit),
                fallback_file_limit=MULTIPART_MAX_FILES,
                **browse_context(scope, key, title, folder), **results,
            )

        def check_permission():
            check_live_permission(shared=scope == "shared")

        def store_file(name, stream):
            with storage_errors():
                storage().upload(key, folder, name, stream, upload_limit, check_permission)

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
                check_live_permission(shared=scope == "shared")
                storage().move(key, filename, folder, request.form.get("name", ""))
            flash("Changes saved.")
            return redirect(folder_url(scope, key, folder), code=303)

        with storage_errors():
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
        return render_template(
            "admin.html", page_title="Administration", users=users, roles=ROLES, logs=logs,
            storage_path=str(storage().root), pending_path=setting("storage_path"),
            storage_override=app.config["STORAGE_OVERRIDE"], **admin_status(),
        )

    @app.get("/admin/status")
    def live_status():
        can_admin()
        return render_template("admin_status.html", **admin_status())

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
                if app.config["STORAGE_OVERRIDE"]:
                    abort(409, "The HOSTIT_STORAGE environment setting controls the storage path.")
                path = validate_root(
                    request.form.get("path", ""), PROJECT,
                    Path(app.config["DEFAULT_STORAGE_ROOT"]).absolute(), Path(app.instance_path)
                )
                if path != storage().root and (path.is_relative_to(storage().root) or storage().root.is_relative_to(path)):
                    abort(400, "Choose a directory separate from the current storage directory.")
                save_setting("storage_path", str(path))
                audit(actor.username, "Set next storage directory", path)
                flash("Storage directory saved. The setting takes effect after restart.")
            else:
                abort(400, "Unknown settings action.")
            db.session.commit()
        return redirect(url_for("admin"), code=303)

    @app.route("/admin/users/<int:user_id>", methods=["GET", "POST"])
    def admin_user(user_id):
        can_admin()
        if user_id == g.user.id:
            abort(400, "Ask another administrator to update your account.")
        if request.method == "GET":
            return render_template(
                "admin_user.html", page_title="Manage user", target=db.get_or_404(User, user_id), roles=ROLES
            )
        with storage().lock:
            actor = check_live_permission(admin=True)
            target = db.get_or_404(User, user_id)
            if request.form.get("target_uuid") != target.uuid_4:
                abort(409, "This account changed. Open its management page again.")
            action = request.form.get("action")
            if action == "role":
                new_role = {"0": USER, "1": ADMIN}.get(request.form.get("role"))
                if new_role is None:
                    abort(400, "Choose User or Administrator.")
                if target.role != new_role:
                    audit(actor.username, "Changed user role", f"{target.username} · {target.rank} → {ROLES[new_role]}")
                    target.role = new_role
                    revoke_logins(target.id)
                flash("User role saved.")
            elif action == "delete":
                if request.form.get("confirm") != target.username:
                    abort(400, "Enter the exact username to confirm account deletion.")
                audit(actor.username, "Deleted user account", f"{target.username} · {target.uuid_4}")
                revoke_logins(target.id)
                if app.config["LEGACY_FILES"]:
                    db.session.execute(text("DELETE FROM file WHERE owner_id = :id"), {"id": target.id})
                db.session.delete(target)
                flash("Account deleted. Its storage remains available under All server files.")
            else:
                abort(400, "Unknown account action.")
            db.session.commit()
        return redirect(url_for("admin"), code=303)


def provision_admin(app, username):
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
            user = User(username=username, password_hash=generate_password_hash(password), role=ADMIN)
            db.session.add(user)
            db.session.flush()
            storage().ensure_area(user.uuid_4)
        else:
            user.role = ADMIN
            revoke_logins(user.id)
        audit("Local console", "Provisioned administrator", username)
        db.session.commit()
    print(f"Administrator ready: {username}")


def main():
    parser = argparse.ArgumentParser(description="Run Host It Anyware on a trusted local network.")
    parser.add_argument("--host", help="Private IPv4 interface address or 127.0.0.1 for this computer only")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--mdns", action="store_true", help="Advertise a .local hostname on your network")
    parser.add_argument("--hostname", default="hostitanyware", help="mDNS hostname label")
    parser.add_argument("--max-upload-gib", type=int, default=20)
    commands = parser.add_subparsers(dest="command")
    admin = commands.add_parser("admin", help="Create or promote an administrator at the local console")
    admin.add_argument("username")
    try:
        args = parser.parse_args()
        if args.command == "admin":
            provision_admin(create_app(), args.username)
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
            "UPLOAD_LIMIT": args.max_upload_gib * 1024**3,
        })
        from waitress import serve

        with app.extensions["storage"].server_lock(), advertise(host, args.port, hostname) as local_url:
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
