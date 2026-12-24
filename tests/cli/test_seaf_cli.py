"""Pure-logic tests for app/seaf-cli. No daemon or pysearpc needed."""
import contextlib
import importlib.machinery
import importlib.util
import io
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


class FakeRpc:
    """Daemon side of the calls the pause and approval commands make."""

    def __init__(self, pause='0', held=None, legacy=False):
        self.config = {cli.PAUSE_KEY: pause}
        self.held = held
        self.legacy = legacy  # stores the pause without acting on it

    def seafile_get_config(self, key):
        return self.config.get(key)

    def seafile_set_config(self, key, value):
        self.config[key] = value
        return 0

    def is_auto_sync_enabled(self):
        return self.legacy or self.config[cli.PAUSE_KEY] == '0'

    def seafile_set_repo_property(self, repo_id, key, value):
        if (repo_id, key, value) != ('lib', 'release-upload-hold', self.held):
            return -1
        self.held = None
        return 0

    def get_repo_property(self, repo_id, key):
        return self.held

    def get_repo_list(self, start, limit):
        return [types.SimpleNamespace(id='lib', name='Docs', auto_sync=True)]

    def get_repo_sync_task(self, repo_id):
        return None

    def get_file_sync_errors(self, offset, limit):
        return []


class CommandTest(unittest.TestCase):
    def run_cli(self, rpc, *argv):
        """Returns (exit code, output)."""
        out = io.StringIO()
        with mock.patch.object(cli, 'get_rpc_client', return_value=rpc), \
             mock.patch.object(cli, '_conf_dir', return_value='/nonexistent'), \
             mock.patch.object(cli, '_check_seafile'), \
             mock.patch.object(cli.time, 'time', return_value=1000), \
             mock.patch.object(sys, 'argv', ['seaf-cli', argv[0], '-c', 'conf', *argv[1:]]), \
             contextlib.redirect_stdout(out):
            try:
                cli.main()
            except SystemExit as e:
                return e.code, out.getvalue()
        return 0, out.getvalue()

    def test_pause_and_resume(self):
        rpc = FakeRpc()
        self.assertEqual(self.run_cli(rpc, 'pause')[0], 0)
        self.assertEqual(rpc.config, {cli.PAUSE_KEY: '-1'})
        self.assertEqual(self.run_cli(rpc, 'pause', '--for', '1h')[0], 0)
        self.assertEqual(rpc.config, {cli.PAUSE_KEY: '4600'})
        self.assertEqual(self.run_cli(rpc, 'resume')[0], 0)
        self.assertEqual(rpc.config, {cli.PAUSE_KEY: '0'})

    def test_pause_reports_failure(self):
        rpc = FakeRpc()
        with mock.patch.object(rpc, 'seafile_set_config', return_value=-1):
            self.assertEqual(self.run_cli(rpc, 'pause'), (1, 'Failed to pause auto sync\n'))
        self.assertEqual(self.run_cli(FakeRpc(legacy=True), 'pause')[0], 1)

    def test_missing_pause_key_uses_legacy_switches(self):
        rpc = FakeRpc()
        rpc.config.clear()
        rpc.enable_auto_sync = mock.Mock(return_value=0)
        rpc.disable_auto_sync = mock.Mock(return_value=0)
        self.assertEqual(self.run_cli(rpc, 'pause', '--for', '1h')[0], 1)
        rpc.disable_auto_sync.assert_not_called()
        self.assertEqual(self.run_cli(rpc, 'pause')[0], 0)
        rpc.disable_auto_sync.assert_called_once_with()
        self.assertEqual(self.run_cli(rpc, 'resume')[0], 0)
        rpc.enable_auto_sync.assert_called_once_with()
        self.assertEqual(rpc.config, {})

    def test_doctor_only_reads_the_pause(self):
        for pause, shown in [('0', 'enabled'), ('-1', 'paused\n'), ('900', 'paused until')]:
            rpc = FakeRpc(pause)
            code, out = self.run_cli(rpc, 'doctor')
            self.assertEqual(code, 0)
            self.assertIn('Auto sync: ' + shown, out)
            self.assertEqual(rpc.config[cli.PAUSE_KEY], pause)

    def test_approve_upload(self):
        rpc = FakeRpc(held='second')
        self.assertIn('seaf-cli approve-upload lib second', self.run_cli(rpc, 'doctor')[1])
        failure = (1, 'Could not approve this snapshot. Run seaf-cli doctor and try again.\n')
        self.assertEqual(self.run_cli(rpc, 'approve-upload', 'lib', 'first'), failure)
        self.assertEqual(rpc.held, 'second')
        self.assertEqual(self.run_cli(rpc, 'approve-upload', 'lib', 'second'), (0, 'Upload approved\n'))
        self.assertIsNone(rpc.held)
        self.assertEqual(self.run_cli(rpc, 'approve-upload', 'lib', 'second'), failure)
        with mock.patch.object(rpc, 'seafile_set_repo_property', side_effect=OSError):
            self.assertEqual(self.run_cli(rpc, 'approve-upload', 'lib', 'second'), failure)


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
