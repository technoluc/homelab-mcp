"""Read inventory credentials from fixed, private runtime sources."""

import os
import stat


SECRET_DIRECTORY = "/run/secrets/homelab-inventory"
MAX_SECRET_BYTES = 256


def read_secret(source, env_name, filename):
    if source == "env":
        return os.getenv(env_name, "")
    if source != "file":
        raise ValueError("invalid_inventory_secret_source")

    try:
        directory = os.open(SECRET_DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
                raise ValueError("unsafe_inventory_secret_directory")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(filename, flags, dir_fd=directory), "rb") as handle:
                info = os.fstat(handle.fileno())
                if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o400
                        or info.st_uid != os.geteuid() or info.st_nlink != 1):
                    raise ValueError("unsafe_inventory_secret_file")
                raw = handle.read(MAX_SECRET_BYTES + 1)
        finally:
            os.close(directory)
        if not raw or len(raw) > MAX_SECRET_BYTES:
            raise ValueError("invalid_inventory_secret_size")
        return raw.removesuffix(b"\n").decode("ascii")
    except (OSError, UnicodeError):
        raise ValueError("unavailable_inventory_secret") from None
