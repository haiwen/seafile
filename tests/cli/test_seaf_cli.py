"""Pure-logic tests for app/seaf-cli. No daemon or pysearpc needed."""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

SEAF_CLI = os.path.join(os.path.dirname(__file__), '..', '..', 'app', 'seaf-cli')


def load_cli():
    sys.modules.setdefault('seafile', types.ModuleType('seafile'))  # stub: avoid pysearpc
    loader = importlib.machinery.SourceFileLoader('seaf_cli', SEAF_CLI)
    spec = importlib.util.spec_from_loader('seaf_cli', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


cli = load_cli()


class DurationTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(cli.parse_duration('90s'), 90)
        self.assertEqual(cli.parse_duration('30m'), 1800)
        self.assertEqual(cli.parse_duration('1h'), 3600)
        self.assertEqual(cli.parse_duration('1h30m'), 5400)
        self.assertEqual(cli.parse_duration('2d'), 172800)

    def test_invalid(self):
        for text in ['', None, '30', 'm', '1x', '1h 30m', '-5m', '0m', '1.5h', 'abc1h']:
            with self.assertRaises(ValueError, msg=text):
                cli.parse_duration(text)

    def test_resume_due(self):
        self.assertFalse(cli.resume_due(None, 100))
        self.assertFalse(cli.resume_due('', 100))
        self.assertFalse(cli.resume_due('101', 100))
        self.assertTrue(cli.resume_due('100', 100))
        self.assertTrue(cli.resume_due('garbage', 100))


class FakeRpc:
    def __init__(self, resume_at, enabled):
        self.config = {cli.RESUME_AT_KEY: resume_at}
        self.enabled = enabled

    def seafile_get_config(self, key):
        return self.config.get(key)

    def seafile_set_config(self, key, value):
        self.config[key] = value

    def is_auto_sync_enabled(self):
        return self.enabled

    def enable_auto_sync(self):
        self.enabled = True
        return 0


class TimedResumeTest(unittest.TestCase):
    def test_expired_resumes_and_clears(self):
        rpc = FakeRpc('100', False)
        with mock.patch.object(cli.time, 'time', return_value=200):
            self.assertIsNone(cli._apply_timed_resume(rpc))
        self.assertTrue(rpc.enabled)
        self.assertEqual(rpc.config[cli.RESUME_AT_KEY], '')

    def test_pending_stays_paused(self):
        rpc = FakeRpc('300', False)
        with mock.patch.object(cli.time, 'time', return_value=200):
            self.assertEqual(cli._apply_timed_resume(rpc), '300')
        self.assertFalse(rpc.enabled)

    def test_no_deadline_does_nothing(self):
        rpc = FakeRpc(None, False)
        self.assertIsNone(cli._apply_timed_resume(rpc))
        self.assertFalse(rpc.enabled)


class GlibPatternTest(unittest.TestCase):
    def test_semantics(self):
        self.assertTrue(cli.glib_pattern_match('*.log', 'a/b/c.log'))  # '*' crosses '/'
        self.assertTrue(cli.glib_pattern_match('a?c', 'abc'))
        self.assertFalse(cli.glib_pattern_match('a?c', 'ac'))
        self.assertTrue(cli.glib_pattern_match('[ab]', '[ab]'))  # no character classes
        self.assertFalse(cli.glib_pattern_match('[ab]', 'a'))
        self.assertFalse(cli.glib_pattern_match('Thumbs.db', 'thumbs.db'))


class ExplainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wt = os.path.join(self.tmp.name, 'lib')
        os.makedirs(os.path.join(self.wt, 'src', 'deep'))
        os.makedirs(os.path.join(self.wt, 'node_modules', 'pkg'))
        os.makedirs(os.path.join(self.wt, 'build'))
        for rel in ['src/main.c', 'src/deep/x.log', 'node_modules/pkg/index.js', 'build/out',
                    'notes.txt~', '~$report.docx', 'secret.txt']:
            open(os.path.join(self.wt, rel), 'w').close()
        with open(os.path.join(self.wt, 'seafile-ignore.txt'), 'w') as f:
            f.write('# comment\n\nnode_modules/\n*.log\n  secret.txt  \nbuild\n')

    def tearDown(self):
        self.tmp.cleanup()

    def explain(self, rel, **kwargs):
        return cli.explain_path(self.wt, os.path.join(self.wt, rel), **kwargs)

    def test_tracked(self):
        self.assertEqual(self.explain('src/main.c'), 'tracked')
        self.assertEqual(self.explain('seafile-ignore.txt'), 'tracked')
        self.assertEqual(self.explain('.'), 'tracked (library root)')

    def test_ignore_file_patterns(self):
        self.assertIn("'node_modules/'", self.explain('node_modules/pkg/index.js'))
        self.assertIn("node_modules matches", self.explain('node_modules/pkg/index.js'))
        self.assertIn("'*.log'", self.explain('src/deep/x.log'))
        self.assertIn("'secret.txt'", self.explain('secret.txt'))
        # the daemon appends '/' to directories, so 'build' without a slash never matches a dir
        self.assertEqual(self.explain('build/out'), 'tracked')

    def test_builtin_patterns(self):
        self.assertIn("built-in pattern '*~'", self.explain('notes.txt~'))
        self.assertIn('sync_extra_temp_file', self.explain('~$report.docx'))
        self.assertEqual(self.explain('~$report.docx', sync_extra_temp_file=True), 'tracked')

    def test_missing(self):
        self.assertTrue(self.explain('src/nope.c').startswith('not found: src/nope.c'))

    def test_symlinks(self):
        os.symlink(os.path.join(self.wt, 'src'), os.path.join(self.wt, 'alias'))
        self.assertEqual(self.explain('alias/main.c'), 'tracked')
        self.assertIn('ignore_symlinks=true', self.explain('alias/main.c', ignore_symlinks=True))
        os.symlink('missing-target', os.path.join(self.wt, 'dangling'))
        self.assertIn('broken symlink', self.explain('dangling'))

    def test_symlink_cycle(self):
        os.symlink('..', os.path.join(self.wt, 'src', 'up'))
        self.assertIn('symlink cycle', self.explain('src/up/src/main.c'))


class FindRepoTest(unittest.TestCase):
    def test_deepest_worktree_wins(self):
        outer = types.SimpleNamespace(worktree='/data/lib', name='outer')
        inner = types.SimpleNamespace(worktree='/data/lib/nested', name='inner')
        sibling = types.SimpleNamespace(worktree='/data/lib2', name='sibling')
        repos = [outer, inner, sibling, types.SimpleNamespace(worktree=None, name='x')]
        self.assertIs(cli.find_repo_for_path(repos, '/data/lib/a'), outer)
        self.assertIs(cli.find_repo_for_path(repos, '/data/lib/nested/a'), inner)
        self.assertIs(cli.find_repo_for_path(repos, '/data/lib2'), sibling)
        self.assertIsNone(cli.find_repo_for_path(repos, '/data/li'))


if __name__ == '__main__':
    unittest.main()
