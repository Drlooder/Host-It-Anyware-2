import shutil
from pathlib import Path
from uuid import UUID
from werkzeug.utils import secure_filename
from datetime import datetime


STORAGE_PATH = Path(__file__).resolve().parent.parent / "storage"
STORAGE_PATH.mkdir(exist_ok=True)


def get_storage_stats():
    total, used, free = shutil.disk_usage(STORAGE_PATH)

    return {
        "total": f"{total / 1024**3:.2f} GiB",
        "used": f"{used / 1024**3:.2f} GiB",
        "free": f"{free / 1024**3:.2f} GiB",
        "percent": round(used / total * 100, 2)
    }


def get_user_directory(user_uuid):
    user_uuid = str(UUID(str(user_uuid)))

    path = STORAGE_PATH / user_uuid

    if path.is_symlink():
        raise ValueError("Invalid storage directory")

    path.mkdir(exist_ok=True)

    return path


def get_file_path(user_uuid, filename):
    name = secure_filename(filename)

    if not name:
        raise ValueError("Invalid filename")

    path = get_user_directory(user_uuid) / name

    if path.is_symlink():
        raise ValueError("Invalid file path")

    return path


def upload_file(user_uuid, file):
    path = get_file_path(user_uuid, file.filename)

    with path.open("xb") as destination:
        file.save(destination)

    return path.name


def delete_file(user_uuid, filename):
    path = get_file_path(user_uuid, filename)

    if not path.is_file():
        raise FileNotFoundError(filename)

    path.unlink()

    return True


def update_file(user_uuid, filename, new_filename):
    old_path = get_file_path(user_uuid, filename)
    new_path = get_file_path(user_uuid, new_filename)

    if not old_path.is_file():
        raise FileNotFoundError(filename)

    if new_path.exists():
        raise FileExistsError(new_filename)

    old_path.rename(new_path)

    return new_path.name



def get_files(user_uuid):
    directory = get_user_directory(user_uuid)
    files = []

    for file in directory.iterdir():
        if file.is_symlink() or not file.is_file():
            continue

        stats = file.stat()

        files.append({
            "name": file.name,
            "size": f"{stats.st_size / 1024:.2f} KiB",
            "modified": datetime.fromtimestamp(
                stats.st_mtime
            ).strftime("%Y-%m-%d %H:%M")
        })

    return files