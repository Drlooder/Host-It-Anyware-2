from models import User

CONFIG = {
    "ROLES": {
        0:"user",
        1:"admin",
        2:"server"
    }
}

class Client:
    def __init__(self, db_connection, user_id):
        self.db_connection = db_connection
        self.user_id = user_id

    def get_info(self):
        user = self.db_connection.session.get(User, self.user_id)
        if user is None: return None
        return {"id": user.id,"username": user.username,"uuid4": user.uuid_4,"role": user.role}

    def get_role(self):
        user = self.db_connection.session.get(User, self.user_id)
        return user.role if user else None

    def is_server(self):
        return self.get_role == 2
    
    def is_admin(self):
        return self.get_role() == 1

    def is_user(self):
        return self.get_role() == 0

    def get_role_string(self):
        role = self.get_role()
        if role:
            return CONFIG["ROLES"].get(role, "user")