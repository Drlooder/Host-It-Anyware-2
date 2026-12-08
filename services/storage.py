import shutil
from pathlib import Path


def get_storage_stats():
    path = Path(__file__).resolve().parent

    total, used, free = shutil.disk_usage(path)

    return {
        "total": f"{total / (1024 ** 3):.2f} GiB",
        "used": f"{used / (1024 ** 3):.2f} GiB",
        "free": f"{free / (1024 ** 3):.2f} GiB",
        "percent": round((used / total) * 100, 2)
    }