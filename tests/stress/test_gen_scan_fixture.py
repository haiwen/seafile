import os
import tempfile
import unittest

import gen_scan_fixture as g


def walk_counts(root):
    """Count files/symlinks without following links, as a cycle-safe scanner must."""
    files = links = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            if os.path.islink(os.path.join(dirpath, name)):
                links += 1
            elif name in filenames:
                files += 1
    return files, links


class GenerateTest(unittest.TestCase):
    def test_default_counts_and_cleanup(self):
        with g.scan_fixture() as (root, counts):
            self.assertEqual(counts, {"aliases": 12, "cycles": 1, "src_files": 40, "ignored_files": 200})
            files, links = walk_counts(root)
            self.assertEqual(links, 13)
            # 3 files per framework + src + ignored + seafile-ignore.txt
            self.assertEqual(files, 9 + 40 + 200 + 1)
        self.assertFalse(os.path.exists(os.path.dirname(root)))

    def test_scale_is_linear(self):
        with g.scan_fixture(scale=3) as (_, counts):
            self.assertEqual(counts["src_files"], 120)
            self.assertEqual(counts["ignored_files"], 600)
            self.assertEqual(counts["aliases"], 12)

    def test_cycle_points_at_ancestor_and_aliases_do_not(self):
        with g.scan_fixture() as (root, _):
            fw = os.path.join(root, "qt", "lib", "QtCore.framework")
            cycle = os.path.join(fw, "Versions", "5", "qt-root")
            self.assertEqual(os.path.realpath(cycle), os.path.realpath(os.path.join(root, "qt")))
            for alias in ("Headers", "Resources", "QtCore", "Versions/Current"):
                target = os.path.realpath(os.path.join(fw, alias))
                self.assertTrue(os.path.exists(target), alias)
                self.assertTrue(target.startswith(os.path.realpath(fw) + os.sep), alias)
                self.assertFalse(os.path.realpath(os.path.join(fw, alias)).endswith(os.sep + "qt"))

    def test_ignore_file(self):
        with g.scan_fixture() as (root, _):
            with open(os.path.join(root, "seafile-ignore.txt")) as f:
                self.assertIn("build/", f.read().splitlines())

    def test_burst(self):
        with g.scan_fixture(scale=2) as (root, _):
            counts = g.burst(root, scale=2)
            self.assertEqual(counts, {"modified": 20, "deleted": 20, "renamed": 20, "created": 20})
            names = os.listdir(os.path.join(root, "src"))
            self.assertEqual(len(names), 80 - 20 + 20)
            self.assertEqual(sum(n.startswith("renamed-") for n in names), 20)
            self.assertEqual(sum(n.startswith("new") for n in names), 20)
            with open(os.path.join(root, "src", "file00000.cpp")) as f:
                self.assertIn("changed", f.read())

    def test_burst_too_large(self):
        with g.scan_fixture() as (root, _):
            with self.assertRaises(ValueError):
                g.burst(root, scale=3)


class SafetyTest(unittest.TestCase):
    def test_refuses_non_empty_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "keep"), "w").close()
            with self.assertRaises(ValueError):
                g.generate(tmp)
            self.assertEqual(os.listdir(tmp), ["keep"])

    def test_refuses_profile_paths(self):
        for marker in g.PROFILE_MARKERS:
            with self.assertRaises(ValueError):
                g.generate(os.path.join(os.path.expanduser("~"), marker, "x"))

    def test_bad_scale(self):
        with self.assertRaises(ValueError):
            g.generate("/nonexistent-unused", scale=0)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "wt")
            with self.assertLogs("gen_scan_fixture", "INFO"):
                g.main(["--out", out, "--burst"])
            self.assertTrue(os.path.isfile(os.path.join(out, "src", "new00000.cpp")))


if __name__ == "__main__":
    unittest.main()
