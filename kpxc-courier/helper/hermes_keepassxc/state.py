"""Private association bearer state, bound to exactly one canonical home."""
import json
import os
from pathlib import Path
import secrets
import stat
from contextlib import contextmanager

from .errors import KeePassError
from .protocol import decode, parse_object


@contextmanager
def directory(home, *, create=False):
    home = Path(home)
    path = home / "keepassxc"
    try:
        home_info = home.lstat()
        if (home.is_symlink() or home.resolve() != home.absolute()
                or not stat.S_ISDIR(home_info.st_mode) or home_info.st_uid != os.getuid()
                or home_info.st_mode & 0o022):
            raise KeePassError("state")
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            raise KeePassError("association") from None
        try:
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise KeePassError("state")
            yield fd
        finally:
            os.close(fd)
    except OSError:
        raise KeePassError("state") from None


def validate(value, home):
    if (not isinstance(value, dict) or type(value.get("version")) is not int or value.get("version") != 1
            or value.get("home") != str(Path(home).resolve())):
        raise KeePassError("association")
    for key in ("id", "hash"):
        if not isinstance(value.get(key), str) or not 1 <= len(value[key]) <= 256:
            raise KeePassError("state")
    decode(value.get("key"), 32)
    return value


def read_at(home, directory_fd):
    try:
        # A FIFO must reach descriptor validation without waiting for a writer.
        fd = os.open("association.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > 4096):
                raise KeePassError("state")
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise KeePassError("state")
        return validate(parse_object(raw.decode("utf-8")), home), info
    except FileNotFoundError:
        raise KeePassError("association") from None
    except (OSError, ValueError):
        raise KeePassError("state") from None


def load(home):
    with directory(home) as directory_fd:
        return read_at(home, directory_fd)[0]


def save(home, value):
    value = validate({**value, "version": 1, "home": str(Path(home).resolve())}, home)
    raw = json.dumps(value, separators=(",", ":")).encode()
    with directory(home, create=True) as directory_fd:
        name = ".association-" + secrets.token_hex(12)
        created = published = False
        written = None
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
            created = True
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
                written = os.fstat(stream.fileno())
            # Exclusive atomic publication also rejects concurrent pairing and existing state.
            current = (Path(home) / "keepassxc").lstat()
            opened = os.fstat(directory_fd)
            if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                raise KeePassError("state")
            os.link(name, "association.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd,
                    follow_symlinks=False)
            published = True
            os.fsync(directory_fd)
            os.unlink(name, dir_fd=directory_fd)
            created = False
            os.fsync(directory_fd)
        except (OSError, KeePassError):
            # Roll back only our inode; never delete a concurrent replacement. Cleanup
            # failures remain sanitized and the caller must inspect state before retrying.
            try:
                if published and written is not None:
                    target = os.stat("association.json", dir_fd=directory_fd, follow_symlinks=False)
                    if (target.st_dev, target.st_ino) == (written.st_dev, written.st_ino):
                        os.unlink("association.json", dir_fd=directory_fd)
                if created:
                    os.unlink(name, dir_fd=directory_fd)
                os.fsync(directory_fd)
            except OSError:
                raise KeePassError("state") from None
            raise KeePassError("state") from None


def replace(home, expected, value):
    """Atomically swap a validated association for a verified new one.

    Refuses if the current file is no longer exactly ``expected`` (a concurrent remove or pairing):
    someone else's write is never overwritten. The previous file is replaced by rename, so
    readers see the old or the new association, never neither."""
    value = validate({**value, "version": 1, "home": str(Path(home).resolve())}, home)
    raw = json.dumps(value, separators=(",", ":")).encode()
    with directory(home) as directory_fd:
        current, validated = read_at(home, directory_fd)
        if current != expected:
            raise KeePassError("state")
        name = ".association-" + secrets.token_hex(12)
        created = False
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
            created = True
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            target = os.stat("association.json", dir_fd=directory_fd, follow_symlinks=False)
            folder = (Path(home) / "keepassxc").lstat()
            opened = os.fstat(directory_fd)
            if ((target.st_dev, target.st_ino) != (validated.st_dev, validated.st_ino)
                    or (folder.st_dev, folder.st_ino) != (opened.st_dev, opened.st_ino)):
                raise KeePassError("state")
            os.rename(name, "association.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            created = False
            os.fsync(directory_fd)
        except (OSError, KeePassError):
            if created:
                try:
                    os.unlink(name, dir_fd=directory_fd)
                except OSError:
                    pass
            raise KeePassError("state") from None


def remove(home):
    with directory(home) as directory_fd:
        _, validated = read_at(home, directory_fd)
        try:
            current = os.stat("association.json", dir_fd=directory_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (validated.st_dev, validated.st_ino):
                raise KeePassError("state")
            os.unlink("association.json", dir_fd=directory_fd)
            os.fsync(directory_fd)
        except OSError:
            raise KeePassError("state") from None
