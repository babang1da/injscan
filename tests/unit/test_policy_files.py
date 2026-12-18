"""P1-5, SEC-30: file policy - pure checks without I/O."""

import stat
import unittest
from pathlib import PurePosixPath

from injscan.errors import InputError, PolicyDenied
from injscan.policy.files import check_file

REGULAR = stat.S_IFREG | 0o644
MAX_BYTES = 1000


class PolicyTestCase(unittest.TestCase):
    def assert_denied(self, path: str, check: str, *, mode: int = REGULAR, size: int = 100) -> None:
        with self.assertRaises(PolicyDenied) as caught:
            check_file(PurePosixPath(path), mode, size, MAX_BYTES)
        self.assertEqual(caught.exception.check, check)


class SecretFilesTest(PolicyTestCase):
    SECRET_PATHS = (
        "/home/anna/project/.env",
        "/home/anna/project/.env.production",
        "/srv/app/.ENV",
        "/home/anna/.ssh/id_rsa",
        "/home/anna/.ssh/id_ed25519",
        "/home/anna/.ssh/id_ecdsa_sk",
        "/etc/ssl/private/server.key",
        "/etc/ssl/certs/ca.pem",
        "/home/anna/cert.p12",
        "/home/anna/identity.pfx",
        "/home/anna/store.kdbx",
        "/home/anna/.aws/credentials",
        "/home/anna/.kube/config",
        "/home/anna/.gnupg/secring.gpg",
        "/home/anna/.docker/config.json",
        "/home/anna/.azure/azure.json",
        "/home/anna/.gcloud/credentials.db",
        "/home/anna/.netrc",
        "/home/anna/.npmrc",
        "/home/anna/.pgpass",
        # SEC-30: name variants, backups and shell histories.
        "/home/anna/project/.envrc",
        "/home/anna/project/.env2",
        "/home/anna/project/.netrc.bak",
        "/home/anna/project/.npmrc.old",
        "/home/anna/project/.pgpass~",
        "/home/anna/project/.htpasswd.old",
        "/home/anna/project/.pypirc",
        "/home/anna/project/.git-credentials",
        "/home/anna/project/.wgetrc",
        "/home/anna/project/.my.cnf",
        "/home/anna/project/.bashrc",
        "/home/anna/project/.zsh_history",
        "/home/anna/project/.mysql_history",
        "/home/anna/project/credentials",
        "/home/anna/project/credentials.txt",
        "/home/anna/project/service-account.json",
        "/home/anna/project/service_account (2).json",
        "/home/anna/project/server.key.bak",
        "/home/anna/project/server.key.txt",
        "/home/anna/project/token.txt",
        "/home/anna/project/secrets.yaml",
        "/home/anna/project/terraform.tfvars",
        "/home/anna/project/kubeconfig",
        "/home/anna/project/.vault-token",
        "/home/anna/project/my.private_key.pem",
        # Accepted false denial: the name contains "password".
        "/home/anna/project/password-generator.py",
    )

    def test_secret_files_are_denied_by_name_or_directory(self) -> None:
        # Criterion P1-5 (1).
        for path in self.SECRET_PATHS:
            with self.subTest(path=path):
                self.assert_denied(path, "file.secrets")

    def test_prefix_match_covers_key_variants(self) -> None:
        # `id_rsa*` and `.env.*` from architecture.md section 6.4.
        for path in ("/keys/id_rsa_work", "/app/.env.staging", "/app/id_ed25519.pub"):
            with self.subTest(path=path):
                self.assert_denied(path, "file.secrets")

    def test_ordinary_files_pass(self) -> None:
        # Ordinary names are not confused with secrets: tokens are checked on [._-] boundaries.
        for path in (
            "/home/anna/project/notes.txt",
            "/home/anna/project/environment.md",
            "/home/anna/Downloads/identity-document.pdf",
            "/etc/ssl/certs/README",
            "/home/anna/project/tokenizer.json",
            "/home/anna/project/authors.txt",
            "/home/anna/project/monkey-island.md",
        ):
            with self.subTest(path=path):
                check_file(PurePosixPath(path), REGULAR, 100, MAX_BYTES)


class NonRegularTest(PolicyTestCase):
    def test_fifo_device_and_directory_are_denied(self) -> None:
        # Criterion P1-5 (2).
        modes = {
            "fifo": stat.S_IFIFO | 0o600,
            "directory": stat.S_IFDIR | 0o755,
            "char device": stat.S_IFCHR | 0o644,
            "block device": stat.S_IFBLK | 0o644,
            "socket": stat.S_IFSOCK | 0o600,
        }
        for label, mode in modes.items():
            with self.subTest(kind=label):
                self.assert_denied("/home/anna/object", "file.not_regular", mode=mode)

    def test_type_is_checked_before_the_name(self) -> None:
        # A FIFO with a secret-file name is denied as a non-regular object.
        self.assert_denied("/home/anna/.ssh/id_rsa", "file.not_regular", mode=stat.S_IFIFO | 0o600)


class SizeTest(PolicyTestCase):
    def test_size_limit(self) -> None:
        # Criterion P1-5 (3).
        check_file(PurePosixPath("/home/anna/notes.txt"), REGULAR, MAX_BYTES, MAX_BYTES)
        with self.assertRaises(InputError):
            check_file(PurePosixPath("/home/anna/notes.txt"), REGULAR, MAX_BYTES + 1, MAX_BYTES)

    def test_secret_file_is_denied_before_its_size_is_reported(self) -> None:
        # The size of a secret file is information about it too.
        self.assert_denied("/home/anna/.env", "file.secrets", size=10**9)


if __name__ == "__main__":
    unittest.main()
