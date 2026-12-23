"""Print the checksum of the pinned setup inputs, in installation order."""
import hashlib
import sys
from pathlib import Path

files = ["requirements.txt", "collections/requirements.yml"]
if sys.argv[1] == "1":
    files.extend(["requirements-dev.txt", "config/tools.yml"])

digest = hashlib.sha256()
for filename in files:
    digest.update(Path(filename).read_bytes())
print(digest.hexdigest())
