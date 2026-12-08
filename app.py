from flask import Flask, render_template, session, redirect, url_for, request
from flask_socketio import SocketIO
from werkzeug.security import check_password_hash, generate_password_hash

from database import db
from models import User, File
from services.client import Client
from services.storage import get_storage_stats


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

    return render_template(
        "files.html",
        user=info,
        role=client.get_role_string(),
        folders=[],
        files=[]
    )

if __name__ == "__main__":
    socketio.run(app=app, debug=True)