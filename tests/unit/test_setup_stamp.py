"""The dependency checksum that setup.sh writes and doctor.sh checks."""
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STANDARD = ["requirements.txt", "collections/requirements.yml"]
DEV = STANDARD + ["requirements-dev.txt", "config/tools.yml"]


def stamp(*args):
    out = subprocess.run([sys.executable, "scripts/dependency-stamp.py", *args],
                         cwd=ROOT, check=True, capture_output=True, text=True)
    return out.stdout.strip()


def concat_sha256(files):
    # What `cat files | sha256sum` gave before 0.2.2, so existing stamps stay valid.
    return hashlib.sha256(b"".join((ROOT / f).read_bytes() for f in files)).hexdigest()


def test_standard_stamp_matches_previous_format():
    assert stamp("0") == stamp() == concat_sha256(STANDARD)


def test_dev_stamp_covers_developer_inputs():
    assert stamp("1") == concat_sha256(DEV) != stamp("0")
