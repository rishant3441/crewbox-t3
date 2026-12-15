"""Root's files and folders get the modes crewbox means, whatever the umask."""

import tests  # noqa: F401  the guard (tests/__init__.py): first, so it holds when this file runs alone
import os
import stat
import tempfile
import unittest
from unittest import mock

from crewbox import rootfile


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


class RootFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_umask = os.umask(0o077)  # crewbox's own (agentbox.py)
        self.addCleanup(os.umask, self.old_umask)
        patcher = mock.patch.object(rootfile.os, "chown")
        self.chown = patcher.start()
        self.addCleanup(patcher.stop)

    def test_folders_made_are_755_under_umask_077(self):
        folder = os.path.join(self.tmp.name, "etc", "crewbox", "deep")
        made = rootfile.ensure_dir(folder)
        self.assertEqual(made, [os.path.join(self.tmp.name, "etc"), os.path.join(self.tmp.name, "etc", "crewbox"),
                                folder])
        for path in made:
            self.assertEqual(mode(path), 0o755, path)
        self.assertEqual(rootfile.ensure_dir(folder), [])
        os.chmod(folder, 0o700)
        rootfile.ensure_dir(folder)
        self.assertEqual(mode(folder), 0o700)  # an existing folder is left as it is

    def test_write_is_atomic_root_owned_and_has_its_mode(self):
        path = os.path.join(self.tmp.name, "etc", "crewbox", "rules.nft")
        rootfile.write(path, "one\n")
        self.assertEqual(mode(path), 0o644)
        self.assertEqual(mode(os.path.dirname(path)), 0o755)
        self.chown.assert_called_with(path + ".crewbox-tmp", 0, 0)
        rootfile.write(path, "two\n", mode=0o600)
        self.assertEqual(rootfile.read(path), "two\n")
        self.assertEqual(mode(path), 0o600)
        self.assertEqual(os.listdir(os.path.dirname(path)), ["rules.nft"])

    def test_a_link_in_the_temporary_files_place_is_replaced_not_followed(self):
        path = os.path.join(self.tmp.name, "file")
        target = os.path.join(self.tmp.name, "target")
        with open(target, "w") as f:
            f.write("theirs")
        os.symlink(target, path + ".crewbox-tmp")
        rootfile.write(path, "ours")
        with open(target) as f:
            self.assertEqual(f.read(), "theirs")
        self.assertEqual(rootfile.read(path), "ours")

    def test_remove(self):
        folder = os.path.join(self.tmp.name, "user@1001.service.d")
        path = os.path.join(folder, "x.conf")
        rootfile.write(path, "x")
        self.assertTrue(rootfile.remove(path))
        self.assertFalse(rootfile.remove(path))
        self.assertTrue(rootfile.remove_empty_dir(folder))
        rootfile.write(path, "x")
        self.assertFalse(rootfile.remove_empty_dir(folder))  # not empty: kept
        self.assertIsNone(rootfile.read(os.path.join(folder, "absent")))


if __name__ == "__main__":
    unittest.main()
