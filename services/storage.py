from contextlib import contextmanager
from datetime import datetime
import logging
import os
from pathlib import Path, PureWindowsPath
import shutil
import stat
from tempfile import NamedTemporaryFile
from threading import RLock
from uuid import UUID, uuid4

import psutil


SHARED = "shared"
GROUP_PREFIX = "group-"
CHUNK_SIZE = 1024 * 1024
STAGING = ".hostit-staging"
LOG = logging.getLogger(__name__)
WINDOWS_DEVICES = {
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "123456789¹²³"),
}


def validate_name(name):
    """Use names that can safely be moved between Windows and Linux."""
    if (
        not name or name != name.strip() or name.endswith(".")
        or len(name.encode("utf-8")) > 255
        or any(char in '<>:"/\\|?*' or ord(char) < 32 or ord(char) == 127 for char in name)
        or name.split(".", 1)[0].rstrip().upper() in WINDOWS_DEVICES
    ):
        raise ValueError("Use a valid file or folder name without reserved characters.")
    return name


def area_key(value):
    if value == SHARED:
        return value
    try:
        identity = value.removeprefix(GROUP_PREFIX)
        if identity == str(UUID(identity)):
            return value
    except (ValueError, TypeError, AttributeError):
        pass
    raise ValueError("Invalid storage area.")


def format_size(size):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if size < 1024 or unit == "PiB":
            return f"{size} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def _checked_stat(path):
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or (stat.S_ISREG(info.st_mode) and info.st_nlink > 1)
    ):
        raise ValueError("Linked files and folders are unavailable.")
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        raise ValueError("This type of filesystem entry is unavailable.")
    return info


def validate_root(value, project, default_root, instance):
    path = Path(value)
    if not path.is_absolute() or PureWindowsPath(str(path)).drive.startswith("\\"):
        raise ValueError("Enter the absolute path to a local storage directory.")
    _checked_stat(path)
    resolved = path.resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError("The storage path must be a directory.")
    if resolved != default_root and (
        resolved.is_relative_to(project) or project.is_relative_to(resolved)
        or resolved.is_relative_to(instance) or instance.is_relative_to(resolved)
    ):
        raise ValueError("Choose a dedicated directory outside the application and database folders.")
    return resolved


def directory_choices(value, *, protected, terminal):
    """List real local directories without descending into application or storage data."""
    if os.name == "nt":
        roots = sorted({
            Path(partition.mountpoint).anchor for partition in psutil.disk_partitions()
            if Path(partition.mountpoint).is_absolute()
            and not Path(partition.mountpoint).drive.startswith("\\")
            and "remote" not in partition.opts.split(",")
        })
    else:
        roots = ["/"]
    if not value:
        return dict(path="", parent="", directories=[dict(name=root, path=root) for root in roots])

    path = Path(value)
    if not path.is_absolute() or path.anchor.casefold() not in {root.casefold() for root in roots} or ".." in path.parts:
        raise ValueError("Choose an absolute directory on a local drive.")
    if path not in terminal and any(path.is_relative_to(root) for root in protected):
        raise PermissionError(path)
    for ancestor in (*reversed(path.parents), path):
        if not stat.S_ISDIR(_checked_stat(ancestor).st_mode):
            raise NotADirectoryError(ancestor)
    directory = path.resolve(strict=True)
    if directory not in terminal and any(directory.is_relative_to(root) for root in protected):
        raise PermissionError(directory)

    directories = []
    if directory not in terminal:
        for child in directory.iterdir():
            if child not in terminal and any(child.is_relative_to(root) for root in protected):
                continue
            try:
                if stat.S_ISDIR(_checked_stat(child).st_mode):
                    directories.append(dict(name=child.name, path=str(child)))
            except (OSError, ValueError):
                continue
    parent = str(directory.parent) if directory.parent != directory else ""
    if any(directory.parent.is_relative_to(root) for root in protected):
        parent = ""
    return dict(path=str(directory), parent=parent, directories=sorted(directories, key=lambda item: item["name"].casefold()))


class Storage:
    def __init__(self, root, *, lock=None, name="Primary storage"):
        self.root = Path(root)
        self.lock = lock if lock is not None else RLock()
        self.name = name

    def _check_root(self):
        try:
            info = _checked_stat(self.root)
        except FileNotFoundError as error:
            raise OSError("The configured storage directory is unavailable.") from error
        if not stat.S_ISDIR(info.st_mode):
            raise OSError("The configured storage path is no longer a directory.")

    def _area(self, key, create=False):
        self._check_root()
        root = self.root / area_key(key)
        if create:
            root.mkdir(exist_ok=True, mode=0o700)
        if not stat.S_ISDIR(_checked_stat(root).st_mode):
            raise NotADirectoryError(root)
        return root

    def ensure_area(self, key):
        with self.lock:
            self._area(key, create=True)

    def _locate(self, key, relative):
        root = self._area(key)
        path = root
        info = _checked_stat(path)
        if relative:
            for part in relative.split("/"):
                path /= validate_name(part)
                info = _checked_stat(path)
        return path, info

    def _directory(self, key, folder):
        path, info = self._locate(key, folder)
        if not stat.S_ISDIR(info.st_mode):
            raise NotADirectoryError(path)
        return path

    def check_directory(self, key, folder):
        with self.lock:
            self._directory(key, folder)

    def _entries(self, path):
        for child in path.iterdir():
            try:
                validate_name(child.name)
                yield child, _checked_stat(child)
            except (ValueError, FileNotFoundError):
                continue

    def area_keys(self):
        with self.lock:
            self._check_root()
            keys = []
            for path, info in self._entries(self.root):
                if stat.S_ISDIR(info.st_mode):
                    try:
                        keys.append(area_key(path.name))
                    except ValueError:
                        continue
            return sorted(keys)

    def _details(self, path, relative, info, count=None):
        directory = stat.S_ISDIR(info.st_mode)
        return {
            "name": path.name,
            "path": relative,
            "directory": directory,
            "count": count,
            "size": format_size(info.st_size) if not directory else None,
            "modified": datetime.fromtimestamp(info.st_mtime).astimezone(),
        }

    def list(self, key, folder):
        with self.lock:
            parent = self._directory(key, folder)
            items = []
            for path, info in self._entries(parent):
                count = None
                if stat.S_ISDIR(info.st_mode):
                    try:
                        count = sum(1 for _ in self._entries(path))
                    except PermissionError:
                        pass
                relative = f"{folder}/{path.name}" if folder else path.name
                items.append(self._details(path, relative, info, count))
            return sorted(items, key=lambda item: (not item["directory"], item["name"].casefold()))

    def item(self, key, relative):
        with self.lock:
            path, info = self._locate(key, relative)
            return self._details(path, relative, info)

    def create_folder(self, key, folder, name):
        with self.lock:
            target = self._directory(key, folder) / validate_name(name)
            target.mkdir(mode=0o700)

    def _staging(self):
        self._check_root()
        stage = self.root / STAGING
        stage.mkdir(exist_ok=True, mode=0o700)
        if not stat.S_ISDIR(_checked_stat(stage).st_mode):
            raise NotADirectoryError(stage)
        return stage

    @contextmanager
    def server_lock(self):
        """Allow one serving process per storage directory and clear interrupted uploads."""
        stage = self._staging()
        path = stage / "server.lock"
        if os.path.lexists(path):
            _checked_stat(path)
        with path.open("a+b") as marker:
            try:
                if os.name == "nt":
                    import msvcrt

                    marker.seek(0)
                    msvcrt.locking(marker.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(marker, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                raise OSError("The storage directory is already in use or could not be locked.") from error
            for file in stage.glob("upload-*"):
                if stat.S_ISREG(file.lstat().st_mode):
                    file.unlink()
            yield

    def upload(self, key, folder, name, stream, max_bytes, on_publish, *, check_quota=None):
        name = validate_name(name)
        with self.lock:
            directory = self._directory(key, folder)
            original = directory.stat()
            target = directory / name
            if os.path.lexists(target):
                raise FileExistsError(target)
            temporary = NamedTemporaryFile(dir=self._staging(), prefix="upload-", delete=False)
            partial = Path(temporary.name)
        try:
            with temporary:
                written = 0
                while chunk := stream.read(CHUNK_SIZE):
                    written += len(chunk)
                    if written > max_bytes:
                        raise UploadTooLarge
                    temporary.write(chunk)
                temporary.flush()
                os.fsync(temporary.fileno())
            with self.lock:
                on_publish()
                if not os.path.samestat(original, self._directory(key, folder).stat()):
                    raise FileNotFoundError("The destination folder changed during upload.")
                if os.path.lexists(target):
                    raise FileExistsError(target)
                if check_quota is not None:
                    check_quota(written)
                if os.name == "nt":
                    partial.rename(target)
                else:
                    os.link(partial, target)
                    partial.unlink()
        finally:
            try:
                partial.unlink(missing_ok=True)
            except OSError:
                LOG.exception("Could not remove an upload temporary file.")

    @contextmanager
    def download_path(self, key, relative):
        with self.lock:
            path, info = self._locate(key, relative)
            if not stat.S_ISREG(info.st_mode):
                raise FileNotFoundError(path)
            yield path

    def move(self, key, relative, folder, name):
        with self.lock:
            source, info = self._locate(key, relative)
            destination = self._directory(key, folder) / validate_name(name)
            if str(source) == str(destination):
                return
            if stat.S_ISDIR(info.st_mode) and destination.is_relative_to(source):
                raise ValueError("A folder cannot be moved into itself.")
            if os.path.lexists(destination):
                raise FileExistsError(destination)
            source.rename(destination)

    def delete(self, key, relative, *, file_only=False):
        with self.lock:
            path, info = self._locate(key, relative)
            if not stat.S_ISDIR(info.st_mode):
                path.unlink()
                return True
            if file_only or not relative:
                raise ValueError("Select files in the current folder to delete.")
            retired = self._staging() / f"delete-{uuid4().hex}"
            path.rename(retired)
        try:
            shutil.rmtree(retired)
        except OSError:
            LOG.exception("A removed folder needs cleanup under %s.", retired)
            return False
        return True

    def usage(self, key):
        with self.lock:
            try:
                folders = [self._area(key)]
            except FileNotFoundError:
                return 0
            total = 0
            while folders:
                for path, info in self._entries(folders.pop()):
                    if stat.S_ISDIR(info.st_mode):
                        folders.append(path)
                    else:
                        total += info.st_size
            return total

    def stats(self):
        self._check_root()
        total, used, available = shutil.disk_usage(self.root)
        return {
            "total": format_size(total),
            "used": format_size(used),
            "free": format_size(available),
            "percent": round(100 * used / total, 1) if total else 0,
        }


class UploadTooLarge(ValueError):
    pass
