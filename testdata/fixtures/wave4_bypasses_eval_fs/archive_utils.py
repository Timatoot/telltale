import tarfile as tar
from pathlib import Path

UPLOAD_DIR = Path("/var/uploads")
STAGING_DIR = Path("/tmp/extracted")


def extract_tarball(filename: str) -> int:
    """Unpack a tarball from the upload directory into staging."""
    archive_path = UPLOAD_DIR / filename
    with tar.open(archive_path, "r:*") as archive:
        archive.extractall(STAGING_DIR)
        return len(archive.getmembers())
