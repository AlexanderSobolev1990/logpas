#!/usr/bin/env python3
"""Integration regressions; all vaults, sockets and clipboard helpers live in /tmp."""
import json
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

APP = str(Path(sys.argv.pop(1)).resolve())
FIXTURES = Path(__file__).parent / 'fixtures'
MASTER = 'legacy-master'


class Terminal:
    def __init__(self, args, env):
        self.master, self.slave = pty.openpty()
        self.output = b''
        self.position = 0
        self.process = subprocess.Popen([APP] + args, stdin=self.slave, stdout=self.slave,
                                        stderr=self.slave, env=env, start_new_session=True)

    def expect(self, text, timeout=15):
        expected = text.encode()
        end = time.monotonic() + timeout
        while True:
            found = self.output.find(expected, self.position)
            if found >= 0:
                self.position = found + len(expected)
                return
            if time.monotonic() >= end:
                raise AssertionError(f'timeout waiting for {text!r}: {self.output!r}')
            if select.select([self.master], [], [], 0.05)[0]:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    data = b''
                self.output += data
            if self.process.poll() is not None and expected not in self.output[self.position:]:
                raise AssertionError(f'process exited before {text!r}: {self.output!r}')

    def send(self, text):
        os.write(self.master, text.encode() + b'\n')

    def finish(self):
        code = self.process.wait(timeout=15)
        while select.select([self.master], [], [], 0)[0]:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                break
            if not data:
                break
            self.output += data
        result = self.output.decode(errors='replace')
        os.close(self.master)
        os.close(self.slave)
        return code, result


class Regressions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='logpas-test-')
        self.root = Path(self.temp.name)
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir(mode=0o700)
        self.vault_dir = self.root / '.logpas'
        self.vault_dir.mkdir(mode=0o700)
        self.vault = self.vault_dir / 'vault.enc'
        shutil.copyfile(FIXTURES / 'v1-vault.enc', self.vault)
        self.vault.chmod(0o600)
        fakebin = self.root / 'fakebin'
        fakebin.mkdir()
        xclip = fakebin / 'xclip'
        xclip.write_text('''#!/usr/bin/python3
import os, sys
from pathlib import Path
root = Path(os.environ['LOGPAS_TEST_HOME'])
selection = 'primary' if 'primary' in sys.argv else 'clipboard'
path = root / selection
if '-o' in sys.argv:
    if path.exists(): sys.stdout.buffer.write(path.read_bytes())
else:
    path.write_bytes(sys.stdin.buffer.read())
''')
        xclip.chmod(0o700)
        self.env = os.environ.copy()
        self.env.update(LOGPAS_TEST_HOME=str(self.root), LOGPAS_TEST_RUNTIME=str(self.runtime),
                        PATH=str(fakebin) + os.pathsep + self.env.get('PATH', ''), DISPLAY=':logpas-test')
        for name in ['WAYLAND_DISPLAY', 'LOGPAS_CACHE_SECONDS', 'LOGPAS_TEST_CRASH_AT', 'LOGPAS_TEST_READ_ERROR']:
            self.env.pop(name, None)
        self.terminals = []

    def tearDown(self):
        for terminal in self.terminals:
            if terminal.process.poll() is None:
                terminal.process.send_signal(signal.SIGTERM)
                terminal.process.wait(timeout=5)
                os.close(terminal.master)
                os.close(terminal.slave)
        # Identify only sockets in this test's private runtime directory.
        processes = []
        for path in self.runtime.glob('logpas/*.sock'):
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(path))
                    processes.append(struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0])
            except OSError:
                pass
        for pid in processes:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        end = time.monotonic() + 3
        while list(self.runtime.glob('logpas/*.sock')) and time.monotonic() < end:
            time.sleep(0.02)
        self.temp.cleanup()

    def terminal(self, args, **env):
        terminal = Terminal(args, dict(self.env, **env))
        self.terminals.append(terminal)
        return terminal

    def command(self, args, **env):
        return subprocess.run([APP] + args, env=dict(self.env, **env), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=15)

    def auth(self, args, password=MASTER, **env):
        terminal = self.terminal(args, **env)
        terminal.expect('Master password: ')
        terminal.send(password)
        return terminal

    def unlock(self, timeout=120):
        code, output = self.auth(['--list', '--timeout', str(timeout)]).finish()
        self.assertEqual(code, 0, output)

    def finish_entry(self, terminal, password='new-secret'):
        terminal.expect('Entry password: ')
        terminal.send(password)
        terminal.expect('Repeat entry password: ')
        terminal.send(password)
        return terminal.finish()

    def test_old_vault_and_empty_vault_compatibility(self):
        original = self.vault.read_bytes()
        self.unlock()
        result = self.command(['--show', 'legacy-site'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('legacy-secret', result.stdout)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse(list(self.vault_dir.glob('clipboard.key*')))
        shutil.copyfile(FIXTURES / 'v1-empty-vault.enc', self.vault)
        code, output = self.auth(['--list', '--no-cache']).finish()
        self.assertEqual(code, 0, output)
        self.assertNotIn('legacy-site', output)

    def test_concurrent_updates_preserve_both_records(self):
        a = self.auth(['--add', 'parallel-a', 'user-a', '--no-cache'])
        a.expect('Entry password: ')
        b = self.auth(['--add', 'parallel-b', 'user-b', '--no-cache'])
        b.expect('Entry password: ')
        for terminal in [a, b]:
            terminal.send('new-secret')
            terminal.expect('Repeat entry password: ')
            terminal.send('new-secret')
        for terminal in [a, b]:
            code, output = terminal.finish()
            self.assertEqual(code, 0, output)
        code, output = self.auth(['--list', '--no-cache']).finish()
        self.assertEqual(code, 0, output)
        self.assertIn('parallel-a', output)
        self.assertIn('parallel-b', output)

    def test_idle_timeout_is_renewed_only_after_success(self):
        self.unlock(timeout=3)
        time.sleep(1.7)
        self.assertEqual(self.command(['--list', '--timeout', '3']).returncode, 0)
        time.sleep(1.7)
        self.assertEqual(self.command(['--list', '--timeout', '3']).returncode, 0)
        time.sleep(1.7)
        self.assertEqual(self.command(['--show', 'missing-site', '--timeout', '3']).returncode, 1)
        time.sleep(1.7)
        terminal = self.terminal(['--list'])
        terminal.expect('Master password: ')
        terminal.send(MASTER)
        self.assertEqual(terminal.finish()[0], 0)

    def test_concurrent_cached_commands_do_not_ask_for_master_again(self):
        self.unlock()
        a = self.terminal(['--add', 'cached-a', 'user'])
        a.expect('Entry password: ')
        b = self.terminal(['--add', 'cached-b', 'user'])
        b.expect('Entry password: ')
        for terminal in [a, b]:
            terminal.send('cached-secret')
            terminal.expect('Repeat entry password: ')
            terminal.send('cached-secret')
            code, output = terminal.finish()
            self.assertEqual(code, 0, output)
            self.assertNotIn('Master password', output)
        result = self.command(['--list'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('cached-a', result.stdout)
        self.assertIn('cached-b', result.stdout)

    def test_lock_no_cache_and_legacy_key_removal(self):
        (self.vault_dir / 'clipboard.key').write_bytes(b'obsolete')
        (self.vault_dir / 'clipboard.key.tmp.123').write_bytes(b'obsolete')
        self.unlock()
        self.assertFalse(list(self.vault_dir.glob('clipboard.key*')))
        self.assertEqual(self.command(['--lock'], LOGPAS_CACHE_SECONDS='invalid').returncode, 0)
        self.assertEqual(self.auth(['--list', '--no-cache']).finish()[0], 0)
        self.assertEqual(self.auth(['--list'], LOGPAS_CACHE_SECONDS='0').finish()[0], 0)
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_lock_during_cached_command_cannot_unlock_session_again(self):
        self.unlock()
        terminal = self.terminal(['--add', 'pending-site', 'user'])
        terminal.expect('Entry password: ')
        self.assertEqual(self.command(['--lock']).returncode, 0)
        terminal.send('pending-secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('pending-secret')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertIn('session was locked', output)
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_hung_clipboard_helper_has_a_deadline(self):
        self.unlock(timeout=3)
        (self.root / 'fakebin/xclip').write_text('#!/usr/bin/python3\nimport time\ntime.sleep(30)\n')
        start = time.monotonic()
        result = self.command(['--cp', 'legacy-site'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('timed out', result.stderr)
        self.assertLess(time.monotonic() - start, 6)
        time.sleep(1.3)
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_update_delete_and_authenticated_import(self):
        self.unlock()
        self.assertEqual(self.finish_entry(self.terminal(['--upd', 'legacy-site', 'updated-user']), 'updated-secret')[0], 0)
        result = self.command(['--show', 'legacy-site'])
        self.assertIn('updated-user', result.stdout)
        self.assertIn('updated-secret', result.stdout)
        terminal = self.auth(['--del', 'legacy-site'])
        terminal.expect('Repeat master password: ')
        terminal.send(MASTER)
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual(self.command(['--show', 'legacy-site']).returncode, 1)
        source = self.root / 'import.json'
        entry = {'site': 'imported-site', 'login': 'imported-user', 'password': 'imported-secret'}
        source.write_text(json.dumps({'entries': [entry, entry]}))
        original = self.vault.read_bytes()
        self.assertEqual(self.command(['--enc', str(source)]).returncode, 1)
        self.assertEqual(self.vault.read_bytes(), original)
        source.write_text(json.dumps({'entries': [entry]}))
        terminal = self.terminal(['--enc', str(source)])
        terminal.expect('Current master password: ')
        terminal.send(MASTER)
        terminal.expect('New master password: ')
        terminal.send('import-master')
        terminal.expect('Repeat new master password: ')
        terminal.send('import-master')
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual(self.command(['--lock']).returncode, 0)
        code, output = self.auth(['--show', 'imported-site'], 'import-master').finish()
        self.assertEqual(code, 0, output)
        self.assertIn('imported-secret', output)

    def test_external_change_invalidates_cached_key(self):
        self.unlock()
        stamp = self.vault.stat()
        os.utime(self.vault, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1000000))
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_fresh_authentication_and_master_password_change(self):
        self.unlock()
        code, output = self.auth(['--all']).finish()
        self.assertEqual(code, 0, output)
        self.assertIn('legacy-secret', output)
        code, output = self.auth(['--dec']).finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(json.loads((self.vault_dir / 'vault.json').read_text())['entries'][0]['site'], 'legacy-site')
        terminal = self.auth(['--del', 'missing-site'])
        terminal.expect('Repeat master password: ')
        terminal.send(MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        terminal = self.auth(['--passwd'])
        terminal.expect('New master password: ')
        terminal.send('changed-master')
        terminal.expect('Repeat new master password: ')
        terminal.send('changed-master')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.command(['--lock']).returncode, 0)
        self.assertEqual(self.auth(['--list'], 'changed-master').finish()[0], 0)
        self.assertEqual(self.auth(['--all'], MASTER).finish()[0], 1)

    def test_backup_validation_confirmation_and_missing_primary(self):
        original = self.vault.read_bytes()
        self.unlock()
        self.assertEqual(self.finish_entry(self.terminal(['--add', 'new-site', 'new-user']))[0], 0)
        backup = self.vault_dir / 'vault.enc.bak'
        self.assertEqual(backup.read_bytes(), original)
        damaged = bytearray(self.vault.read_bytes())
        damaged[-1] ^= 1
        self.vault.write_bytes(damaged)
        self.assertEqual(self.auth(['--all']).finish()[0], 1)
        for confirmation, expected in [('CANCEL', 1), ('RESTORE', 0)]:
            terminal = self.terminal(['--recover'])
            terminal.expect('Backup master password: ')
            terminal.send(MASTER)
            terminal.expect('Type RESTORE: ')
            terminal.send(confirmation)
            self.assertEqual(terminal.finish()[0], expected)
            if expected == 1:
                self.assertEqual(self.vault.read_bytes(), damaged)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertEqual(backup.read_bytes(), original)
        self.vault.unlink()
        result = self.command(['--init'])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--recover', result.stderr)
        result = self.command(['--list'])
        self.assertIn('--recover', result.stderr)
        backup.write_bytes(b'broken')
        result = self.command(['--recover'])
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.vault.exists())

    def test_crash_before_and_after_atomic_replacement(self):
        original = self.vault.read_bytes()
        for point in ['before-replace', 'after-replace']:
            self.vault.write_bytes(original)
            terminal = self.auth(['--add', 'crash-site', 'user', '--no-cache'], LOGPAS_TEST_CRASH_AT=point)
            code, output = self.finish_entry(terminal)
            self.assertEqual(code, 77, output)
            self.assertEqual((self.vault_dir / 'vault.enc.bak').read_bytes(), original)
            if point == 'before-replace':
                self.assertEqual(self.vault.read_bytes(), original)
            code, output = self.auth(['--list', '--no-cache']).finish()
            self.assertEqual(code, 0, output)
            self.assertEqual('crash-site' in output, point == 'after-replace')

    def test_io_errors_and_bad_password_never_create_empty_vault(self):
        original = self.vault.read_bytes()
        code, output = self.auth(['--list', '--no-cache'], LOGPAS_TEST_READ_ERROR='1').finish()
        self.assertEqual(code, 1, output)
        self.assertIn('cannot open vault', output)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertEqual(self.auth(['--list', '--no-cache'], 'wrong').finish()[0], 1)
        self.assertEqual(self.vault.read_bytes(), original)
        self.vault.unlink()
        self.assertNotEqual(self.command(['--add', 'new', 'user']).returncode, 0)
        self.assertFalse(self.vault.exists())

    def test_signals_restore_terminal_echo(self):
        for requested_signal in [signal.SIGINT, signal.SIGTERM]:
            terminal = self.terminal(['--list', '--no-cache'])
            terminal.expect('Master password: ')
            self.assertFalse(termios.tcgetattr(terminal.slave)[3] & termios.ECHO)
            terminal.process.send_signal(requested_signal)
            self.assertEqual(terminal.process.wait(timeout=5), 128 + requested_signal)
            self.assertTrue(termios.tcgetattr(terminal.slave)[3] & termios.ECHO)
            terminal.finish()

    def test_initialization_and_cli_errors(self):
        self.vault.unlink()
        terminal = self.terminal(['--init', '--no-cache'])
        terminal.expect('New master password: ')
        terminal.send('new-master')
        terminal.expect('Repeat new master password: ')
        terminal.send('new-master')
        self.assertEqual(terminal.finish()[0], 0)
        original = self.vault.read_bytes()
        self.assertEqual(original[:7], b'LPASS01')
        self.assertEqual(self.command(['--init']).returncode, 1)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertEqual(self.auth(['--show', 'missing-site'], 'new-master').finish()[0], 1)
        for args in [['--gen', '0'], ['--gen', '-1'], ['--gen', '4097'], ['--list', '--all'],
                     ['--add', 'only-site'], ['--list', '--timeout', '-1']]:
            self.assertNotEqual(self.command(args).returncode, 0, args)
        generated = self.command(['--gen', '32'])
        self.assertEqual(generated.returncode, 0)
        self.assertEqual(len(generated.stdout.rstrip('\n')), 32)
        help_text = self.command(['--help']).stdout
        line = next(line for line in help_text.splitlines() if '--show arg' in line)
        self.assertEqual(line.index('Show'), 20)

    def test_clipboard_deadline_survives_cli_and_preserves_other_selection(self):
        self.unlock()
        start = time.monotonic()
        self.assertEqual(self.command(['--cp', 'legacy-site']).returncode, 0)
        time.sleep(4)
        self.assertEqual(self.command(['--cl', 'legacy-site']).returncode, 0)
        second = time.monotonic()
        (self.root / 'primary').write_text('user-replacement')
        # Turning off key caching must not cancel the independent clipboard timer.
        self.assertEqual(self.auth(['--list', '--no-cache']).finish()[0], 0)
        time.sleep(max(0, start + 61 - time.monotonic()))
        self.assertEqual((self.root / 'clipboard').read_text(), 'legacy-user')
        time.sleep(max(0, second + 61 - time.monotonic()))
        self.assertEqual((self.root / 'clipboard').read_text(), '')
        self.assertEqual((self.root / 'primary').read_text(), 'user-replacement')


if __name__ == '__main__':
    if '--quick' in sys.argv:
        sys.argv.remove('--quick')
        suite = unittest.TestSuite(Regressions(name) for name in unittest.defaultTestLoader.getTestCaseNames(Regressions)
                                   if not name.startswith('test_clipboard_deadline'))
        sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
    unittest.main(verbosity=2)
