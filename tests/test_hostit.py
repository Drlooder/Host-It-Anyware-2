from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from hashlib import sha256
from io import BytesIO
from ipaddress import IPv4Network
import os
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

from werkzeug.security import generate_password_hash

from app import MIB, create_app, main, provision_admin
from database import db
from models import SERVER, GroupShare, LoginSession, StorageLocation, User
from services.network import allowed_peer, mdns_hostname, select_listener
from services.storage import CHUNK_SIZE, STAGING, Storage, UploadTooLarge


class AppTests(TestCase):
    def setUp(self):
        self.temp = self.enterContext(TemporaryDirectory(prefix="hostit-test-"))
        self.root = Path(self.temp)
        self.data = self.root / "files"
        self.instance = self.root / "instance"
        self.enterContext(patch.dict(os.environ, {"HOSTIT_INSTANCE": str(self.instance), "HOSTIT_STORAGE": ""}))
        self.app = self.make_app()
        self.client = self.app.test_client()

    def make_app(self, **config):
        app = create_app({"TESTING": True, "DEFAULT_STORAGE_ROOT": self.data, **config})
        with app.app_context():
            self.addCleanup(db.engine.dispose)
        return app

    def csrf(self, client, path):
        response = client.get(path)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        field = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(field)
        return field[1].decode()

    def post(self, client, path, data=None, csrf_page=None):
        values = dict(data or {})
        values["csrf_token"] = self.csrf(client, csrf_page or path)
        return client.post(path, data=values)

    def register(self, client, name, extra=None):
        return self.post(client, "/sign-up", dict(
            username=name, password="correct password", password_verify="correct password", **(extra or {})
        ))

    def login(self, client, name, password="correct password"):
        return self.post(client, "/auth", {"username": name, "password": password})

    def account(self, name):
        with self.app.app_context():
            user = db.session.execute(db.select(User).filter_by(username=name)).scalar_one()
            return user.id, user.uuid_4, user.role

    def create_user(self, name, admin=False):
        client = self.app.test_client()
        self.assertEqual(self.register(client, name, {"role": "1"}).status_code, 303)
        self.assertEqual(self.account(name)[2], 0)
        if admin:
            provision_admin(self.app, name)
        self.assertEqual(self.login(client, name).status_code, 303)
        return client, self.account(name)

    def raw_upload(self, client, name, data, **query):
        page = "/upload?" + urlencode(query)
        return client.post(page + "&" + urlencode({"name": name}), data=data, headers={
            "X-Upload-Mode": "raw", "X-CSRF-Token": self.csrf(client, page),
            "Content-Type": "application/octet-stream",
        })

    def create_share(self, manager, name, members, password=""):
        response = self.post(manager, "/admin/shares/new", {
            "action": "save", "name": name, "member": members, "password": password,
        })
        self.assertEqual(response.status_code, 303, response.get_data(as_text=True))
        with self.app.app_context():
            share = db.session.scalar(db.select(GroupShare).where(GroupShare.name == name))
            return share.id, share.storage_key

    def test_registration_session_and_logout(self):
        self.assertEqual(self.client.get("/").location, "/auth")
        self.assertEqual(self.client.post("/sign-up", data={"role": "1"}).status_code, 400)
        user, (_, key, _) = self.create_user("Alice")
        self.assertTrue((self.data / key).is_dir())
        home = user.get("/")
        self.assertIn(b"Alice", home.data)
        self.assertIn(b">User</span>", home.data)
        cookie = user.get_cookie("hostit_session")
        self.assertTrue(cookie.http_only)
        self.assertEqual(cookie.same_site, "Strict")
        self.assertEqual(user.post("/logout").status_code, 400)
        self.assertEqual(self.post(user, "/logout", csrf_page="/").status_code, 303)
        user.set_cookie("hostit_session", cookie.value)
        self.assertEqual(user.get("/session/presence").status_code, 401)

    def test_login_rate_limit_carries_across_apps(self):
        self.register(self.client, "Alice")
        for _ in range(5):
            self.assertEqual(self.login(self.client, "Alice", "wrong").status_code, 401)
        renewed = self.make_app().test_client()
        response = self.login(renewed, "Alice")
        self.assertEqual(response.status_code, 429)
        self.assertGreater(int(response.headers["Retry-After"]), 0)

    def test_nested_files_move_rename_ranges_and_delete(self):
        user, (_, key, _) = self.create_user("Alice")
        self.assertEqual(self.post(user, "/create-folder", {"name": "Photos"}, "/files").status_code, 303)
        self.assertEqual(self.post(
            user, "/create-folder?folder=Photos", {"name": "2026"}, "/files?folder=Photos"
        ).status_code, 303)
        target = "Photos/2026"
        response = self.raw_upload(user, "résumé #1.txt", b"0123456789", folder=target)
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        self.assertIn(b"1 item", user.get("/files?folder=Photos").data)
        self.assertIn(b"10 B", user.get(response.json["next"]).data)
        self.assertEqual(self.raw_upload(user, "résumé #1.txt", b"overwrite", folder=target).status_code, 409)
        path = "/files/download/Photos/2026/r%C3%A9sum%C3%A9%20%231.txt"
        response = user.get(path, headers={"Range": "bytes=2-4"})
        self.assertEqual((response.status_code, response.data), (206, b"234"))
        response.close()

        edit = "/files/item/Photos/2026/r%C3%A9sum%C3%A9%20%231.txt"
        self.assertEqual(self.post(user, edit, {"action": "move", "name": "Renamed.txt", "destination": ""}).status_code, 303)
        self.assertEqual((self.data / key / "Renamed.txt").read_bytes(), b"0123456789")
        self.assertEqual(self.post(
            user, "/files/item/Photos", {"action": "move", "name": "Photos", "destination": "Photos/2026"}
        ).status_code, 400)
        self.assertEqual(self.post(
            user, "/files/item/Photos/2026", {"action": "move", "name": "Archive", "destination": "Photos"}
        ).status_code, 303)
        self.assertTrue((self.data / key / "Photos" / "Archive").is_dir())
        self.assertEqual(self.post(user, "/files/item/Photos", {"action": "delete"}).status_code, 400)
        self.assertEqual(self.post(user, "/files/item/Photos", {"action": "delete", "confirm": "yes"}).status_code, 303)
        self.assertFalse((self.data / key / "Photos").exists())
        self.assertEqual(self.post(user, "/files/item/Renamed.txt", {"action": "delete", "confirm": "yes"}).status_code, 303)
        self.assertFalse((self.data / key / "Renamed.txt").exists())

    def test_multipart_empty_upload_and_bad_filenames(self):
        user, (_, key, _) = self.create_user("Alice")
        response = self.post(user, "/upload", {"file": (BytesIO(b""), "empty.txt")})
        self.assertEqual(response.status_code, 303)
        self.assertEqual((self.data / key / "empty.txt").stat().st_size, 0)
        for name in ("../x", "bad\\path", "CON.txt", "notes.", "x:stream", "LPT9"):
            self.assertEqual(self.raw_upload(user, name, b"data").status_code, 400, name)

    def test_multipart_batch_to_nested_folder(self):
        user, (_, key, _) = self.create_user("Alice")
        self.assertEqual(self.post(user, "/create-folder", {"name": "Photos"}, "/files").status_code, 303)
        path = "/upload?folder=Photos"
        self.assertIn(b" multiple ", user.get(path).data)
        names = [f"file-{number}.txt" for number in range(10)]
        response = self.post(user, path, {"file": [(BytesIO(name.encode()), name) for name in names]})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.location, "/files?folder=Photos")
        self.assertIn(b"10 files uploaded", user.get(response.location).data)
        for name in names:
            self.assertEqual((self.data / key / "Photos" / name).read_bytes(), name.encode())

    def test_multipart_batch_preserves_conflicting_files_and_saves_the_rest(self):
        user, (_, key, _) = self.create_user("Alice")
        self.assertEqual(self.raw_upload(user, "existing.txt", b"original").status_code, 201)
        response = self.post(user, "/upload", {"file": [
            (BytesIO(b"replacement"), "existing.txt"),
            (BytesIO(b"first copy"), "new.txt"),
            (BytesIO(b"second copy"), "new.txt"),
            (BytesIO(b""), "empty.txt"),
        ]})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Uploaded 2 of 4 files", response.data)
        self.assertIn(b"A file or folder with that name already exists", response.data)
        personal = self.data / key
        self.assertEqual((personal / "existing.txt").read_bytes(), b"original")
        self.assertEqual((personal / "new.txt").read_bytes(), b"first copy")
        self.assertEqual((personal / "empty.txt").stat().st_size, 0)

    def test_upload_limits(self):
        self.app = self.make_app(UPLOAD_LIMIT=8)
        user, (_, key, _) = self.create_user("Alice")
        self.assertEqual(self.raw_upload(user, "oversize.txt", b"012345678").status_code, 413)
        response = self.post(user, "/upload", {"file": (BytesIO(b"012345678"), "oversize.txt")})
        self.assertEqual(response.status_code, 413)
        self.assertFalse((self.data / key / "oversize.txt").exists())

    def test_bulk_delete_only_removes_selected_files_in_the_current_folder(self):
        user, (_, key, _) = self.create_user("Alice")
        folder = self.data / key / "Photos"
        folder.mkdir()
        (folder / "Subfolder").mkdir()
        for name in ("first.txt", "second.txt", "keep.txt"):
            (folder / name).write_bytes(b"content")
        page = "/files?folder=Photos"
        delete = "/files/delete?folder=Photos"
        self.assertIn(b'value="first.txt"', user.get(page).data)
        self.assertEqual(user.post(delete, data={"file": "first.txt", "confirm": "yes"}).status_code, 400)
        self.assertEqual(self.post(user, delete, {"file": "first.txt"}, page).status_code, 400)
        self.assertEqual(self.post(user, delete, {
            "file": ["first.txt", "../escape.txt"], "confirm": "yes",
        }, page).status_code, 400)
        self.assertTrue((folder / "first.txt").is_file())
        response = self.post(user, delete, {"file": ["first.txt", "second.txt"], "confirm": "yes"}, page)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.location, page)
        self.assertIn(b"2 files deleted.", user.get(page).data)
        response = self.post(user, delete, {"file": ["keep.txt", "Subfolder"], "confirm": "yes"}, page)
        self.assertEqual(response.status_code, 303)
        self.assertIn(b"Deleted 1 of 2 files.", user.get(page).data)
        self.assertEqual([item.name for item in folder.iterdir()], ["Subfolder"])

    def test_storage_locations_and_quota_across_restarts(self):
        admin, _ = self.create_user("Admin", admin=True)
        user, (user_id, key, _) = self.create_user("Alice")
        destination = self.root / "archive"
        destination.mkdir()
        settings = "/admin/settings"
        add = {"action": "add_location", "name": "Archive", "path": str(destination)}
        self.assertEqual(self.post(admin, settings, dict(add, path=str(self.data)), "/admin").status_code, 400)
        self.assertEqual(self.post(admin, settings, add, "/admin").status_code, 303)
        self.assertEqual(self.post(admin, settings, add, "/admin").status_code, 409)
        self.assertEqual(self.post(admin, settings, {"action": "shared", "shared": "on"}, "/admin").status_code, 303)
        with self.app.app_context():
            volume_id = db.session.scalar(db.select(StorageLocation.id))
        volume = f"volume={volume_id}"
        self.assertEqual(user.get(f"/files?{volume}").status_code, 404)
        page = f"/admin/users/{user_id}"
        quota = {"action": "quota", "target_uuid": key, "limit_mib": "1"}
        self.assertEqual(self.post(admin, page, dict(quota, limit_mib="-1")).status_code, 400)
        self.assertEqual(self.post(admin, page, quota).status_code, 303)
        self.assertEqual(self.raw_upload(user, "primary.bin", b"a" * (MIB // 2)).status_code, 201)

        restarted = self.make_app()
        manager, owner = restarted.test_client(), restarted.test_client()
        for fresh, old in ((manager, admin), (owner, user)):
            fresh.set_cookie("hostit_session", old.get_cookie("hostit_session").value)
        files = f"/files?{volume}"
        self.assertIn(b"Archive</option>", owner.get(files).data)
        self.assertNotIn(b"primary.bin", owner.get(files).data)
        self.assertIn(b"Shared files", manager.get(f"/files?scope=all&{volume}").data)
        self.assertEqual(manager.get(f"/files?scope=all&area=shared&{volume}").status_code, 200)
        response = self.raw_upload(owner, "over.bin", b"b" * (MIB // 2 + 1), volume=volume_id)
        self.assertEqual(response.status_code, 413)
        self.assertIn("personal storage quota", response.json["error"])
        response = self.raw_upload(owner, "archive.bin", b"c" * (MIB // 2), volume=volume_id)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json["next"], files)
        self.assertEqual((destination / key / "archive.bin").stat().st_size, MIB // 2)
        self.assertEqual(self.raw_upload(owner, "shared.bin", b"d", volume=volume_id, scope="shared").status_code, 201)
        self.assertEqual(self.post(manager, page, dict(quota, limit_mib="")).status_code, 303)
        self.assertEqual(self.raw_upload(owner, "extra.bin", b"e", volume=volume_id).status_code, 201)
        with owner.get(f"/files/download/extra.bin?{volume}") as download:
            self.assertEqual(download.data, b"e")
        self.assertEqual(self.post(manager, settings, {
            "action": "remove_location", "location_id": volume_id,
        }, "/admin").status_code, 303)
        self.assertEqual(owner.get(files).status_code, 200)
        self.assertNotIn(volume_id, self.make_app().extensions["storage_volumes"])
        self.assertTrue((destination / key / "extra.bin").is_file())

    def test_lan_launcher_enables_hostname_by_default(self):
        host = "192.168.50.23"
        subnet = IPv4Network("192.168.50.0/24")
        cases = [
            ([], "hostitanyware.local", "http://hostitanyware.local:8000", "Advertised"),
            (["--hostname", "files"], "files.local", None, "Could not advertise"),
            (["--no-mdns"], None, None, "Disabled"),
        ]
        for flags, hostname, advertised_url, status in cases:
            with (
                self.subTest(flags=flags),
                patch("sys.argv", ["app.py", *flags]),
                patch("app.select_listener", return_value=(host, subnet)),
                patch("app.create_app", side_effect=lambda config: self.make_app(**config)),
                patch("app.advertise", return_value=nullcontext(advertised_url)) as advertise,
                patch("waitress.serve") as serve,
            ):
                main()
                advertise.assert_called_once_with(host, 8000, hostname)
                trusted = [host, hostname] if hostname else [host]
                config = serve.call_args.args[0].config
                self.assertEqual(config["TRUSTED_HOSTS"], trusted)
                self.assertEqual(config["LISTEN_ADDRESS"], host)
                self.assertEqual(config["MDNS_HOSTNAME"], hostname)
                self.assertEqual(config["MDNS_STATUS"], status)

    def test_directory_picker_lists_local_folders_and_enforces_the_storage_rules(self):
        manager, _ = self.create_user("Admin", admin=True)
        member, _ = self.create_user("Alice")
        available = self.root / "Available"
        choice = available / "Archive"
        choice.mkdir(parents=True)
        (available / "file.txt").write_text("not a directory", encoding="utf-8")
        endpoint = "/admin/directories"
        self.assertEqual(self.client.get(endpoint).status_code, 401)
        self.assertEqual(member.get(endpoint).status_code, 403)
        self.assertEqual(manager.get("/admin").data.count(b"Browse server"), 2)
        self.assertIn(str(self.root.anchor), [item["path"] for item in manager.get(endpoint).json["directories"]])

        def browse(path, purpose="additional"):
            return manager.get(endpoint, query_string={"path": str(path), "purpose": purpose})

        self.assertEqual(browse("relative").status_code, 400)
        self.assertEqual(browse(str(available / ".." / "instance")).status_code, 400)
        self.assertEqual(browse(self.instance).status_code, 403)
        self.assertEqual(browse(available / "missing").status_code, 404)
        self.assertEqual(browse(available).json["directories"], [{"name": "Archive", "path": str(choice)}])
        picked = browse(choice).json
        self.assertTrue(picked["selectable"])
        self.assertEqual(picked["parent"], str(available))
        self.assertFalse(browse(self.data).json["selectable"])
        primary = browse(self.data, "primary").json
        self.assertTrue(primary["selectable"])
        self.assertEqual(primary["directories"], [])
        self.assertEqual(manager.get(endpoint, query_string={"purpose": "invalid"}).status_code, 400)
        self.assertEqual(self.post(manager, "/admin/settings", {
            "action": "add_location", "name": "Archive", "path": picked["path"],
        }, "/admin").status_code, 303)
        self.assertFalse(browse(choice).json["selectable"])

    def test_server_information_and_additional_drive_capacity(self):
        manager, _ = self.create_user("Admin", admin=True)
        member, _ = self.create_user("Alice")
        additional = self.root / "archive"
        additional.mkdir()
        self.assertEqual(self.post(manager, "/admin/settings", {
            "action": "add_location", "name": "Archive drive", "path": str(additional),
        }, "/admin").status_code, 303)
        fresh = self.make_app(LISTEN_ADDRESS="192.168.50.23", MDNS_HOSTNAME="files.local", MDNS_STATUS="Advertised")
        admin = fresh.test_client()
        admin.set_cookie("hostit_session", manager.get_cookie("hostit_session").value)
        with patch("app.monotonic", return_value=fresh.extensions["started_at"] + 125):
            for page in ("/", "/admin", "/admin/status"):
                response = admin.get(page)
                self.assertEqual(response.status_code, 200)
                for label in ("Archive drive", "0:02:05", "files.local", "192.168.50.23", "Advertised", "Python", sqlite3.sqlite_version):
                    self.assertIn(label.encode(), response.data)
        self.assertNotIn(b"System information", member.get("/").data)
        additional.rmdir()
        response = admin.get("/admin/status")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Drive unavailable", response.data)

    def test_revoke_user_sessions_and_enforce_role_hierarchy(self):
        manager, (admin_id, admin_key, _) = self.create_user("Admin", admin=True)
        user, (user_id, user_key, _) = self.create_user("Alice")
        second_device = self.app.test_client()
        self.assertEqual(self.login(second_device, "Alice").status_code, 303)
        page = f"/admin/users/{user_id}"
        action = {"action": "revoke", "target_uuid": user_key}
        self.assertIn(b"Revoke all sessions", manager.get(page).data)
        self.assertEqual(manager.post(page, data=action).status_code, 400)
        self.assertEqual(self.post(user, page, action, "/").status_code, 403)
        self.assertEqual(self.post(manager, page, dict(action, target_uuid=admin_key)).status_code, 409)
        self.assertEqual(self.post(manager, f"/admin/users/{admin_id}", {
            "action": "role", "role": "0", "target_uuid": admin_key,
        }, "/admin").status_code, 400)
        self.assertEqual(self.post(manager, page, dict(action, action="role", role="2")).status_code, 403)
        response = self.post(manager, page, action)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.location, page)
        self.assertIn(b"no active sessions", manager.get(page).data)
        for client in (user, second_device):
            self.assertEqual(client.get("/session/presence").status_code, 401)
        self.assertEqual(self.account("Alice")[2], 0)
        self.assertEqual(self.login(user, "Alice").status_code, 303)
        self.assertIn(b"Revoked user sessions", manager.get("/admin").data)

        self.create_user("Operator")
        provision_admin(self.app, "Operator", SERVER)
        operator = self.app.test_client()
        self.assertEqual(self.login(operator, "Operator").status_code, 303)
        self.assertEqual(self.post(operator, page, dict(action, action="role", role="2")).status_code, 303)
        self.assertEqual(self.account("Alice")[2], SERVER)
        self.assertEqual(self.post(manager, page, action, "/admin").status_code, 403)

    def test_password_protected_share_checks_membership_and_the_current_session(self):
        manager, _ = self.create_user("Admin", admin=True)
        alice, (_, alice_key, _) = self.create_user("Alice")
        outsider, _ = self.create_user("Bob")
        share_id, key = self.create_share(manager, "Family archive", [alice_key], "shared passphrase")
        args = f"?scope=group&area={key}"
        files = "/files" + args
        unlock = f"/shares/{share_id}/unlock"
        with self.app.app_context():
            share = db.session.get(GroupShare, share_id)
            self.assertTrue(share.password_hash.startswith("scrypt:"))
            self.assertNotIn("shared passphrase", share.password_hash)
        self.assertIn(b"Family archive", alice.get("/shares").data)
        self.assertNotIn(b"Family archive", outsider.get("/shares").data)
        self.assertEqual(outsider.get(unlock).status_code, 404)
        self.assertEqual(outsider.get(files).status_code, 404)
        self.assertEqual(alice.get(files).status_code, 403)
        self.assertEqual(alice.post("/upload" + args + "&name=blocked.txt", data=b"blocked", headers={
            "X-Upload-Mode": "raw", "X-CSRF-Token": self.csrf(alice, "/"),
        }).status_code, 403)
        self.assertEqual(self.post(alice, unlock, {"password": "wrong password"}).status_code, 401)
        response = self.post(alice, unlock, {"password": "shared passphrase"})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.location, files)
        self.assertEqual(self.post(alice, "/create-folder" + args, {"name": "Photos"}, files).status_code, 303)
        self.assertEqual(self.raw_upload(alice, "album.txt", b"family", scope="group", area=key, folder="Photos").status_code, 201)
        with alice.get("/files/download/Photos/album.txt" + args) as download:
            self.assertEqual(download.data, b"family")
        self.assertEqual(outsider.get("/files/download/Photos/album.txt" + args).status_code, 404)
        second_device = self.app.test_client()
        self.assertEqual(self.login(second_device, "Alice").status_code, 303)
        self.assertEqual(second_device.get("/files/download/Photos/album.txt" + args).status_code, 403)
        with manager.get(f"/files/download/Photos/album.txt?scope=all&area={key}") as download:
            self.assertEqual(download.data, b"family")

        archive = self.root / "archive"
        archive.mkdir()
        self.assertEqual(self.post(manager, "/admin/settings", {
            "action": "add_location", "name": "Archive", "path": str(archive),
        }, "/admin").status_code, 303)
        with self.app.app_context():
            volume = db.session.scalar(db.select(StorageLocation.id))
        device = self.make_app().test_client()
        device.set_cookie("hostit_session", alice.get_cookie("hostit_session").value)
        extra_folder = f"{files}&volume={volume}"
        response = device.get(extra_folder)
        self.assertEqual(response.status_code, 200)
        self.assertIn(f'name="area" value="{key}"'.encode(), response.data)
        upload = self.raw_upload(device, "backup.txt", b"another drive", scope="group", area=key, volume=volume)
        self.assertEqual(upload.status_code, 201)
        self.assertEqual((archive / key / "backup.txt").read_bytes(), b"another drive")

    def test_group_share_changes_revoke_access_and_preserve_files(self):
        manager, _ = self.create_user("Admin", admin=True)
        alice, (_, alice_key, _) = self.create_user("Alice")
        bob, (_, bob_key, _) = self.create_user("Bob")
        share_id, key = self.create_share(manager, "Project files", [alice_key, bob_key], "old share password")
        unlock = f"/shares/{share_id}/unlock"
        edit = f"/admin/shares/{share_id}"
        files = f"/files?scope=group&area={key}"
        settings = {"action": "save", "name": "Project files", "member": [alice_key, bob_key]}
        for client in (alice, bob):
            self.assertEqual(self.post(client, unlock, {"password": "old share password"}).status_code, 303)
        self.assertEqual(self.raw_upload(alice, "draft.txt", b"keep this", scope="group", area=key).status_code, 201)
        self.assertEqual(self.post(manager, edit, dict(settings, member=[bob_key])).status_code, 303)
        self.assertEqual(alice.get(files).status_code, 404)
        self.assertEqual(self.post(alice, "/files/delete?scope=group&area=" + key, {
            "file": "draft.txt", "confirm": "yes",
        }, "/").status_code, 404)
        self.assertEqual(bob.get(files).status_code, 200)
        self.assertEqual(self.post(manager, edit, settings).status_code, 303)
        self.assertEqual(alice.get(files).status_code, 403)
        self.assertEqual(self.post(manager, edit, dict(settings, password="new share password")).status_code, 303)
        self.assertEqual(bob.get(files).status_code, 403)
        self.assertEqual(self.post(bob, unlock, {"password": "old share password"}).status_code, 401)
        self.assertEqual(self.post(bob, unlock, {"password": "new share password"}).status_code, 303)
        self.assertEqual(self.post(manager, edit, dict(settings, clear_password="yes")).status_code, 303)
        self.assertEqual(alice.get(files).status_code, 200)
        self.assertEqual(self.post(manager, edit, {"action": "remove", "confirm": "wrong"}).status_code, 400)
        self.assertEqual(self.post(manager, edit, {"action": "remove", "confirm": "Project files"}).status_code, 303)
        self.assertEqual(bob.get(files).status_code, 404)
        self.assertEqual((self.data / key / "draft.txt").read_bytes(), b"keep this")
        self.assertIn(b"Unassigned storage", manager.get("/files?scope=all").data)

    def test_share_password_attempts_are_rate_limited(self):
        manager, _ = self.create_user("Admin", admin=True)
        alice, (_, alice_key, _) = self.create_user("Alice")
        share_id, _ = self.create_share(manager, "Limited", [alice_key], "group passphrase")
        unlock = f"/shares/{share_id}/unlock"
        for _ in range(5):
            self.assertEqual(self.post(alice, unlock, {"password": "wrong password"}).status_code, 401)
        response = self.post(alice, unlock, {"password": "group passphrase"})
        self.assertEqual(response.status_code, 429)
        self.assertGreater(int(response.headers["Retry-After"]), 0)

    def test_backend_access_link_and_host_protection(self):
        alice, (alice_id, key, _) = self.create_user("Alice")
        bob, _ = self.create_user("Bob")
        self.assertEqual(self.raw_upload(alice, "secret.txt", b"secret").status_code, 201)
        self.assertEqual(bob.get(f"/download/{alice_id}/secret.txt").status_code, 403)
        self.assertEqual(bob.get(f"/files?scope=all&area={key}").status_code, 403)
        self.assertEqual(self.post(bob, f"/delete/{alice_id}/secret.txt", csrf_page="/").status_code, 403)
        self.assertEqual(bob.get("/admin").status_code, 403)
        self.assertEqual(self.post(bob, "/admin/settings", {"action": "shared"}, "/").status_code, 403)
        self.assertEqual(alice.get("/files?folder=..").status_code, 400)
        self.assertEqual(alice.get("/files/download/%2e%2e/secret.txt").status_code, 400)
        outside = self.root / "outside.txt"
        outside.write_bytes(b"do not expose")
        os.link(outside, self.data / key / "linked.txt")
        self.assertEqual(alice.get("/files/download/linked.txt").status_code, 400)
        self.assertNotIn(b"linked.txt", alice.get("/files").data)
        self.assertEqual(alice.get("/", headers={"Host": "other.local"}).status_code, 400)
        self.assertEqual(alice.get("/", environ_base={"REMOTE_ADDR": "1.2.3.4"}).status_code, 403)
        self.assertEqual(alice.get("/", environ_base={"REMOTE_ADDR": "192.168.1.2"}).status_code, 403)

    def test_admin_roles_shared_activity_and_user_deletion(self):
        admin, (admin_id, _, _) = self.create_user("Admin", admin=True)
        user, (user_id, key, _) = self.create_user("Alice")
        self.assertEqual(user.get("/files?scope=shared").status_code, 404)
        self.assertEqual(self.post(
            admin, "/admin/settings", {"action": "shared", "shared": "on"}, "/admin"
        ).status_code, 303)
        self.assertEqual(self.raw_upload(user, "team.txt", b"shared", scope="shared").status_code, 201)
        response = admin.get("/files/download/team.txt?scope=shared")
        self.assertEqual(response.data, b"shared")
        response.close()
        self.assertEqual(self.post(
            admin, "/admin/settings", {"action": "shared"}, "/admin"
        ).status_code, 303)
        self.assertEqual(user.get("/files?scope=shared").status_code, 404)
        self.assertTrue((self.data / "shared" / "team.txt").is_file())

        self.assertEqual(self.raw_upload(user, "personal.txt", b"personal").status_code, 201)
        admin_scope = f"?scope=all&area={key}"
        self.assertIn(b"personal.txt", admin.get("/files" + admin_scope).data)
        response = admin.get("/files/download/personal.txt" + admin_scope)
        self.assertEqual(response.data, b"personal")
        response.close()
        self.assertIn(b"Downloaded file", admin.get("/admin").data)
        self.assertIn(b"Recently connected users", admin.get("/admin/status").data)
        self.assertEqual(admin.get(f"/admin/users/{admin_id}").status_code, 400)
        page = f"/admin/users/{user_id}"
        self.assertEqual(self.post(admin, page, {"action": "role", "role": "1", "target_uuid": key}).status_code, 303)
        self.assertEqual(user.get("/session/presence").status_code, 401)
        self.assertEqual(self.login(user, "Alice").status_code, 303)
        self.assertEqual(user.get("/admin").status_code, 200)
        self.assertEqual(self.post(admin, page, {"action": "role", "role": "0", "target_uuid": key}).status_code, 303)
        self.assertEqual(user.get("/session/presence").status_code, 401)
        self.assertEqual(self.post(admin, page, {"action": "delete", "confirm": "wrong", "target_uuid": key}).status_code, 400)
        self.assertEqual(self.post(admin, page, {"action": "delete", "confirm": "Alice", "target_uuid": key}).status_code, 303)
        self.assertTrue((self.data / key / "personal.txt").is_file())
        self.assertIn(b"Unassigned", admin.get("/files?scope=all").data)
        item = "/files/item/personal.txt" + admin_scope
        self.assertEqual(self.post(admin, item, {"action": "delete", "confirm": "yes"}).status_code, 303)
        self.assertFalse((self.data / key / "personal.txt").exists())
        self.assertIn(b"Deleted storage item", admin.get("/admin").data)

    def test_restart_and_storage_directory_setting(self):
        admin, (_, key, _) = self.create_user("Admin", admin=True)
        self.assertEqual(self.raw_upload(admin, "persist.bin", b"persistent").status_code, 201)
        cookie = admin.get_cookie("hostit_session").value
        new_app = self.make_app()
        fresh = new_app.test_client()
        fresh.set_cookie("hostit_session", cookie)
        response = fresh.get("/files/download/persist.bin")
        self.assertEqual(response.data, b"persistent")
        response.close()

        destination = self.root / "other"
        destination.mkdir()
        self.assertEqual(self.post(admin, "/admin/settings", {"action": "path", "path": str(self.instance)}, "/admin").status_code, 400)
        self.assertEqual(self.post(admin, "/admin/settings", {"action": "path", "path": str(destination)}, "/admin").status_code, 303)
        self.assertEqual(self.app.extensions["storage"].root, self.data)
        self.assertEqual(self.make_app().extensions["storage"].root, destination)
        self.assertTrue((self.data / key / "persist.bin").is_file())

    def test_expired_session(self):
        client, (user_id, _, _) = self.create_user("Alice")
        with self.app.app_context():
            login = db.session.execute(db.select(LoginSession).filter_by(user_id=user_id)).scalar_one()
            login.expires_at = 1
            db.session.commit()
        self.assertEqual(client.get("/session/presence").status_code, 401)

    def test_legacy_database_upgrade(self):
        legacy_instance = self.root / "legacy"
        legacy_instance.mkdir()
        key = str(uuid4())
        personal = self.data / key
        personal.mkdir()
        (personal / "old.txt").write_text("legacy", encoding="utf-8")
        original_hash = generate_password_hash("oldpass")
        with sqlite3.connect(legacy_instance / "storage.db") as connection:
            connection.executescript("""
                CREATE TABLE user (id INTEGER NOT NULL PRIMARY KEY, username VARCHAR(80) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL, role INTEGER NOT NULL, uuid_4 VARCHAR(36) NOT NULL UNIQUE);
                CREATE TABLE file (id INTEGER NOT NULL PRIMARY KEY, name TEXT, path TEXT, owner_id INTEGER,
                    FOREIGN KEY(owner_id) REFERENCES user (id));
            """)
            connection.execute("INSERT INTO user VALUES (7, 'Legacy Admin', ?, 1, ?)", (original_hash, key))
            connection.execute("INSERT INTO user VALUES (8, 'Legacy Server', ?, 2, ?)", (original_hash, str(uuid4())))
            connection.execute("INSERT INTO file VALUES (1, 'old.txt', ?, 7)", (str(personal / "old.txt"),))
        connection.close()
        with patch.dict(os.environ, {"HOSTIT_INSTANCE": str(legacy_instance)}):
            legacy = self.make_app()
        admin = legacy.test_client()
        self.assertEqual(self.login(admin, "Legacy Admin", "oldpass").status_code, 303)
        self.assertEqual(admin.get("/admin").status_code, 200)
        response = admin.get("/download/7/old.txt")
        self.assertEqual(response.data, b"legacy")
        response.close()
        server = legacy.test_client()
        self.assertEqual(self.login(server, "Legacy Server", "oldpass").status_code, 303)
        self.assertEqual(server.get("/admin").status_code, 200)
        self.assertEqual(admin.get("/admin/users/8").status_code, 403)
        self.assertEqual(self.post(admin, "/admin/users/8", {"action": "role", "role": "0"}, "/admin").status_code, 403)
        self.assertEqual(self.post(server, "/admin/users/7", {
            "action": "role", "role": "0", "target_uuid": key,
        }).status_code, 303)
        self.assertEqual(admin.get("/session/presence").status_code, 401)
        with sqlite3.connect(legacy_instance / "storage.db") as connection:
            self.assertEqual(connection.execute("SELECT password_hash, uuid_4 FROM user WHERE id = 7").fetchone(), (original_hash, key))
            self.assertEqual(connection.execute("SELECT count(*) FROM file").fetchone()[0], 1)
        connection.close()


class StorageTests(TestCase):
    def setUp(self):
        self.temp = self.enterContext(TemporaryDirectory(prefix="hostit-storage-test-"))
        self.root = Path(self.temp)
        self.storage = Storage(self.root)
        self.key = str(uuid4())
        self.storage.ensure_area(self.key)

    def test_concurrent_uploads_do_not_overwrite(self):
        barrier = Barrier(2)

        class PairedStream(BytesIO):
            def read(self, amount):
                if self.tell() == 0:
                    barrier.wait(timeout=5)
                return super().read(amount)

        def upload(payload):
            try:
                self.storage.upload(self.key, "", "same.bin", PairedStream(payload), 100, lambda: None)
                return payload
            except FileExistsError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(upload, (b"first", b"second")))
        self.assertEqual(results.count(None), 1)
        self.assertEqual((self.root / self.key / "same.bin").read_bytes(), next(value for value in results if value))
        self.assertEqual(list((self.root / STAGING).glob("upload-*")), [])

    def test_bounded_transfer_and_failed_upload_cleanup(self):
        class Stream:
            remaining = 9 * CHUNK_SIZE

            def read(self, maximum):
                assert maximum == CHUNK_SIZE
                size = min(maximum, self.remaining)
                self.remaining -= size
                return b"a" * size

        with self.assertRaises(UploadTooLarge):
            self.storage.upload(self.key, "", "too-big.bin", Stream(), 3 * CHUNK_SIZE, lambda: None)
        self.assertFalse((self.root / self.key / "too-big.bin").exists())
        self.assertEqual(list((self.root / STAGING).glob("upload-*")), [])
        self.storage.upload(self.key, "", "large.bin", Stream(), 10 * CHUNK_SIZE, lambda: None)
        with (self.root / self.key / "large.bin").open("rb") as uploaded:
            self.assertEqual(sha256(uploaded.read(CHUNK_SIZE)).digest(), sha256(b"a" * CHUNK_SIZE).digest())
            self.assertEqual(os.fstat(uploaded.fileno()).st_size, 9 * CHUNK_SIZE)

    def test_storage_lock_and_crash_cleanup(self):
        staging = self.root / STAGING
        staging.mkdir()
        (staging / "upload-abandoned").write_bytes(b"incomplete")
        with self.storage.server_lock():
            self.assertFalse((staging / "upload-abandoned").exists())
            with self.assertRaises(OSError), Storage(self.root).server_lock():
                self.fail("A second serving process claimed the same root.")
        with Storage(self.root).server_lock():
            self.assertTrue(staging.is_dir())
        missing = Storage(self.root / "disconnected")
        with self.assertRaisesRegex(OSError, "configured storage directory is unavailable"):
            missing.list(self.key, "")

    def test_lan_validation(self):
        subnet = IPv4Network("192.168.50.0/24")
        self.assertTrue(allowed_peer("192.168.50.23", subnet))
        self.assertFalse(allowed_peer("192.168.51.23", subnet))
        self.assertFalse(allowed_peer("8.8.8.8", subnet))
        self.assertFalse(allowed_peer(None, subnet))
        self.assertEqual(select_listener("127.0.0.1")[0], "127.0.0.1")
        self.assertEqual(mdns_hostname("HostItAnyware"), "hostitanyware.local")
        with self.assertRaises(ValueError):
            mdns_hostname("../example")
