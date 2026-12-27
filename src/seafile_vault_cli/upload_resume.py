from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .lock_registry import LibraryIdentity, state_directory

RESUME_RECORD_SCHEMA_VERSION = 1
RESUME_RECORD_MAX_AGE_SECONDS = 30 * 24 * 60 * 60
MAX_TAG_SECONDS = 4_000_000_000


def new_upload_tag() -> str:
    return datetime.fromtimestamp(secrets.randbelow(MAX_TAG_SECONDS) + 1, UTC).isoformat()


@dataclass
class ResumeRecord:
    tag: str = field(default_factory=new_upload_tag)
    prefixes: dict[int, str] = field(default_factory=dict)

    def note_sent(self, offset: int, digest: str) -> None:
        self.prefixes[offset] = digest
        self.prefixes = dict(sorted(self.prefixes.items())[-2:])


class ResumeStore:
    def __init__(self, identity: LibraryIdentity, remote_path: str) -> None:
        name = hashlib.sha256(f"{identity.key}\n{remote_path}".encode()).hexdigest()
        self.path = state_directory() / "uploads" / f"{name}.json"

    def load(self) -> ResumeRecord | None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if data["schema_version"] != RESUME_RECORD_SCHEMA_VERSION:
                return None
            datetime.fromisoformat(data["tag"])
            return ResumeRecord(data["tag"], {int(offset): str(digest) for offset, digest in data["prefixes"].items()})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None

    def save(self, record: ResumeRecord) -> None:
        payload = {"schema_version": RESUME_RECORD_SCHEMA_VERSION, "tag": record.tag, "prefixes": record.prefixes}
        temporary = self.path.with_suffix(f".{secrets.token_hex(8)}.tmp")
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            os.replace(temporary, self.path)
        except OSError:
            return

    def clear(self) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            return

    def remove_expired(self) -> None:
        oldest = time.time() - RESUME_RECORD_MAX_AGE_SECONDS
        try:
            for path in list(self.path.parent.iterdir()):
                if path.stat().st_mtime < oldest:
                    path.unlink(missing_ok=True)
        except OSError:
            return
