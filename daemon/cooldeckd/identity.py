"""Explicit, non-overwriting bootstrap provisioning; never seed during daemon startup."""
import base64
import json
import os
from pathlib import Path
import re
import secrets
import stat
from .bus import BackendError


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def load_identity(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
                raise BackendError("identity_permissions")
            data = source.read(513)
        record = json.loads(data, object_pairs_hook=unique_object)
        if len(data) > 512 or set(record) != {"version", "board_id", "bootstrap_secret"}:
            raise ValueError()
        if type(record["version"]) is not int or record["version"] != 1:
            raise ValueError()
        if not isinstance(record["board_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", record["board_id"]):
            raise ValueError()
        secret = record["bootstrap_secret"]
        if not isinstance(secret, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", secret):
            raise ValueError()
        key = base64.urlsafe_b64decode(secret + "=")
        if len(key) != 32 or base64.urlsafe_b64encode(key).decode().rstrip("=") != secret:
            raise ValueError()
        return record["board_id"], key
    except FileNotFoundError:
        raise BackendError("identity_not_seeded") from None
    except (OSError, ValueError, TypeError, KeyError):
        raise BackendError("identity_invalid") from None


def seed(directory, confirmation):
    if confirmation != "generate-board-secret":
        raise BackendError("confirmation_required")
    directory = Path(directory)
    # The QR record itself is the board's credential file. A single exclusive
    # directory creation is the enrollment commit boundary: never overwrite/retry
    # a partial seed automatically, and never create a second mismatched copy.
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        raise BackendError("identity_directory_exists") from None
    record = {"version": 1, "board_id": secrets.token_hex(16),
              "bootstrap_secret": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")}
    path = directory / "bootstrap.json"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as target:
            json.dump(record, target, separators=(",", ":"))
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        for parent in (directory, directory.parent):
            fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except OSError:
        raise BackendError("identity_seed_incomplete") from None
    # Deliberately no credential bytes on stdout, stderr, argv or journal.
    return {"seeded": True, "board_id": record["board_id"], "qr_record_path": str(path),
            "owner_enrollment_required": True}
