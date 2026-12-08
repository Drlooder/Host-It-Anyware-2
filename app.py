from flask import Flask, render_template, session, redirect, url_for, request, abort, send_file
from flask_socketio import SocketIO
from werkzeug.security import check_password_hash, generate_password_hash

from database import db
from models import User, File
from services.client import Client
from services.storage import get_storage_stats, get_files, upload_file, get_file_path, delete_file
from services.network import start_mdns

def get_authorized_owner(owner_id):
    if "user_id" not in session:
        abort(401)

    client = Client(db, session["user_id"])

    if client.get_info() is None:
        abort(401)

    if owner_id != session["user_id"] and not client.is_admin():
        abort(403)

    owner = db.session.get(User, owner_id)

    if owner is None:
        abort(404)

    return owner

app = Flask(__name__)
app.secret_key = "123"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///storage.db"

socketio = SocketIO(app)

db.init_app(app)

with app.app_context():
    db.create_all()

@app.route("/")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("auth"))

    client = Client(db, session["user_id"])
    info = client.get_info()

    if info is None:
        session.clear()
        return redirect(url_for("auth"))


    return render_template("dashboard.html", user=info, role=client.get_role_string(), stats=get_storage_stats())

@app.route("/auth", methods=["GET", "POST"])
def auth():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        user = db.session.execute(db.select(User).filter_by(username=username)).scalar_one_or_none()

        if user and password and check_password_hash(user.password_hash, password):
            session.clear()
            session["user_id"] = user.id
            print()

            return redirect(url_for("dashboard"))

        return render_template("auth.html", error="Invalid credentials"), 401

    return render_template("auth.html")

@app.route("/sign-up", methods=["GET", "POST"])
def sign_up():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password_verify = request.form.get("password_verify", "")

        if not username or not password:
            return render_template(
                "auth_sign_up.html",
                error="All fields are required"
            ), 400

        if password != password_verify:
            return render_template(
                "auth_sign_up.html",
                error="Passwords do not match"
            ), 400

        existing_user = db.session.execute(db.select(User).filter_by(username=username)).scalar_one_or_none()

        if existing_user:
            return render_template("auth_sign_up.html",error="Username already exists"), 409

        user = User(username=username,password_hash=generate_password_hash(password))

        db.session.add(user)
        db.session.commit()

        return redirect(url_for("auth"))

    return render_template("auth_sign_up.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("auth"))

@app.route("/files")
def files():
    if "user_id" not in session:
        return redirect(url_for("auth"))

    client = Client(db, session["user_id"])
    info = client.get_info()

    if info is None:
        session.clear()
        return redirect(url_for("auth"))

    admin = client.is_admin()
    scope = request.args.get("scope", "personal")

    if scope == "all":
        if not admin:
            abort(403)

        users = db.session.execute(
            db.select(User)
        ).scalars().all()

    else:
        scope = "personal"
        users = [db.session.get(User, session["user_id"])]

    file_list = []

    for owner in users:
        for file in get_files(owner.uuid_4):
            file["owner"] = owner.username

            file["download_url"] = url_for(
                "download",
                owner_id=owner.id,
                filename=file["name"]
            )

            file["delete_url"] = url_for(
                "delete",
                owner_id=owner.id,
                filename=file["name"]
            )

            file_list.append(file)

    return render_template(
        "files.html",
        user=info,
        role=client.get_role_string(),
        folders=[],
        files=file_list,
        is_admin=admin,
        scope=scope
    )

@app.route("/upload", methods=["GET", "POST"])
def upload():
    if "user_id" not in session:
        return redirect(url_for("auth"))

    client = Client(db, session["user_id"])
    info = client.get_info()

    if info is None:
        session.clear()
        return redirect(url_for("auth"))

    role = client.get_role_string()
    error = None

    if request.method == "POST":
        file = request.files.get("file")

        if not file or not file.filename:
            error = "No file selected."

        else:
            try:
                upload_file(info["uuid4"], file)
                return redirect(url_for("files"))

            except FileExistsError:
                error = "File already exists."

            except ValueError:
                error = "Invalid filename."

            except OSError:
                error = "Unable to save the file."

    return render_template(
        "upload.html",
        user=info,
        role=role,
        error=error
    )

@app.route("/download/<int:owner_id>/<filename>")
def download(owner_id, filename):
    owner = get_authorized_owner(owner_id)

    try:
        path = get_file_path(owner.uuid_4, filename)

        if path.name != filename or not path.is_file():
            abort(404)

        return send_file(path, as_attachment=True)

    except ValueError:
        abort(400)

@app.route("/delete/<int:owner_id>/<filename>", methods=["POST"])
def delete(owner_id, filename):
    owner = get_authorized_owner(owner_id)

    try:
        path = get_file_path(owner.uuid_4, filename)

        if path.name != filename:
            abort(400)

        delete_file(owner.uuid_4, filename)

    except FileNotFoundError:
        abort(404)

    except ValueError:
        abort(400)

    return redirect(url_for("files"))


if __name__ == "__main__":
    zeroconf, info = start_mdns(80)

    try:
        socketio.run(
            app=app,
            host="0.0.0.0",
            port=80,
            debug=False
        )

    finally:
        zeroconf.unregister_service(info)
        zeroconf.close()