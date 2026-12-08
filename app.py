from flask import Flask, render_template, session
from flask_socketio import SocketIO

from database import db
from models import User, File

app = Flask(__name__)
app.secret_key = "123"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///storage.db"

socketio = SocketIO(app)

db.init_app(app)

with app.app_context():
    db.create_all()

@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/auth")
def auth():
    return render_template("auth.html")

@app.route("/files")
def files():
    return render_template("files.html") 

if __name__ == "__main__":
    socketio.run(app=app, debug=True)