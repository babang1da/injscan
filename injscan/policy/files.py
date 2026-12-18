"""File policy: what may be read as input. Architecture.md §6.4, SEC-REQ-08.

Pure functions without I/O: they receive an already resolved path (without symbolic
links), `stat` data and a limit; they return `None` or raise `PolicyDenied` / `InputError`.
A symbolic link to a regular file is allowed: the policy is applied to the resolved path,
so a link to a secret is rejected while a link to a regular file is read. A hard link
does not change the name, so it is rejected by a device and inode match with the `.env*`
files of the source root (SEC-31); the calling code enumerates them — the policy stays pure.

The name is checked after stripping backup suffixes (`.bak`, `.old`, `~`, …): a secret
hidden in `server.key.bak` remains a secret. Logs and shell histories are banned outright:
they regularly contain keys and tokens. False denials are possible for ordinary documents
whose name contains "token", "secret" and the like — that is accepted in exchange for
never feeding a file with real credentials to the model (SEC-30).
"""

import re
import stat
from pathlib import PurePath

from injscan.errors import InputError, PolicyDenied

DENIED_NAMES = frozenset(
    {
        ".env",
        ".npmrc",
        ".netrc",
        ".pgpass",
        ".htpasswd",
        ".credentials",
        ".pypirc",
        ".wgetrc",
        ".my.cnf",
        ".git-credentials",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".zprofile",
        ".zshrc",
        ".zshenv",
        ".kshrc",
        ".profile",
        ".bash_history",
        ".zsh_history",
        ".sh_history",
        ".mysql_history",
        ".psql_history",
        ".python_history",
        ".sqlite_history",
        ".node_repl_history",
        ".lesshst",
        "terraform.tfvars",
        "terraform.tfstate",
        "kubeconfig",
        ".vault-token",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)
DENIED_NAME_PREFIXES = (".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "service-account")
# Name tokens after splitting on dots, underscores and hyphens.
DENIED_NAME_TOKENS = frozenset(
    {
        "credential",
        "credentials",
        "secret",
        "secrets",
        "token",
        "tokens",
        "password",
        "passwd",
        "apikey",
        "privatekey",
        "privatekeys",
        "auth",
        "authtoken",
    }
)
# Name parts after splitting on dots that match key file extensions.
DENIED_SUFFIX_PARTS = frozenset(
    {"pem", "key", "p12", "pfx", "kdbx", "keystore", "jks", "gpg", "asc", "pem-bundle"}
)
DENIED_DIRS = (".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".gcloud")
# Backup and editor suffixes: stripped from the end, then the name is checked again.
_BACKUP_SUFFIXES = (
    "~",
    ".bak",
    ".old",
    ".orig",
    ".save",
    ".swp",
    ".swo",
    ".swn",
    ".tmp",
    ".backup",
    ".safety",
    ".draft",
)
_NAME_TOKENS = re.compile(r"[._\-]+")


def is_secret_name(name: str) -> bool:
    """The file name (lowercased) looks like a secrets file or a backup of one."""
    base = name.lower()
    # Suffixes are stripped repeatedly (`.key.bak.old`); the pass count is capped — A6.
    for _round in range(16):
        before = base
        for suffix in _BACKUP_SUFFIXES:
            if base.endswith(suffix) and len(base) > len(suffix):
                base = base[: -len(suffix)]
        if base == before:
            break
    if base in DENIED_NAMES or base.startswith(DENIED_NAME_PREFIXES):
        return True
    normalized = base.replace("_", "-")
    if "service-account" in normalized or "serviceaccount" in normalized:
        return True
    parts = [part for part in base.split(".") if part]
    if any(part in DENIED_SUFFIX_PARTS for part in parts[1:]):
        return True
    tokens = {token for token in _NAME_TOKENS.split(base) if token}
    return bool(tokens & DENIED_NAME_TOKENS)


def check_file(
    resolved: PurePath,
    mode: int,
    size: int,
    max_bytes: int,
    *,
    protected: frozenset[tuple[int, int]] = frozenset(),
    device: int = 0,
    inode: int = 0,
) -> None:
    """Pre-read check: a regular file, not a secret, size within the limit.

    The check order closes an information leak: a non-regular object (FIFO, device,
    directory) is rejected first, a secret file before the size check. `protected` —
    (device, inode) pairs of the source root's `.env*` files; a match means a hard link
    to a secret (SEC-31).
    """
    if not stat.S_ISREG(mode):
        raise PolicyDenied("file.not_regular", "only regular files can be analyzed")
    lowered = [part.lower() for part in resolved.parts]
    name = lowered[-1] if lowered else ""
    if is_secret_name(name):
        raise PolicyDenied("file.secrets", "the input file looks like a secrets file")
    for directory in DENIED_DIRS:
        if directory in lowered:
            raise PolicyDenied("file.secrets", f"files inside {directory}/ are not analyzed")
    if protected and (device, inode) in protected:
        raise PolicyDenied(
            "file.secrets", "the input file shares its contents with the project's .env"
        )
    if size > max_bytes:
        raise InputError(f"input is larger than max_input_bytes ({max_bytes})")
