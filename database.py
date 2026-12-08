from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

def __call__():
    print("INITIAL DB")