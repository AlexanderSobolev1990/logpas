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
import random
import fcntl
import errno

APP = str(Path(sys.argv.pop(1)).resolve())
FIXTURES = Path(__file__).parent / 'fixtures'
MASTER = 'legacy-master'


class RpcResponse(tuple):
    def __new__(cls, values, epoch, selection, revision):
        response = super().__new__(cls, values)
        response.auth_epoch = epoch
        response.selection = selection
        response.entry_revision = revision
        return response


def process_identity(pid):
    """Track one live Linux process, including its birth time; zombies exited."""
    try:
        fields = Path('/proc/{}/stat'.format(pid)).read_text().rsplit(')', 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return None if fields[0] == 'Z' else fields[19]


class Terminal:
    def __init__(self, args, env, controlling=False, columns=None):
        self.master, self.slave = pty.openpty()
        if columns:
            fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, columns, 0, 0))
        self.attributes = termios.tcgetattr(self.slave)
        self.output = b''
        self.position = 0
        def acquire_terminal():
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        self.process = subprocess.Popen([APP] + args, stdin=self.slave, stdout=self.slave,
                                        stderr=self.slave, env=env, start_new_session=True,
                                        preexec_fn=acquire_terminal if controlling else None)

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
        self.send_bytes(text.encode() + b'\n')

    def send_bytes(self, data):
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(self.master, remaining):]

    def finish(self, timeout=15):
        code = self.process.wait(timeout=timeout)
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
        # The daemon redirects stderr to /dev/null. Persist sanitizer findings
        # in this fixture so a background-only error cannot pass unnoticed.
        self.env['ASAN_OPTIONS'] = self.env.get('ASAN_OPTIONS', '') + ':abort_on_error=1:log_path=' + str(self.root / 'asan')
        self.env['UBSAN_OPTIONS'] = self.env.get('UBSAN_OPTIONS', '') + ':halt_on_error=1:print_stacktrace=1:log_path=' + str(self.root / 'ubsan')
        for name in ['WAYLAND_DISPLAY', 'LOGPAS_CACHE_SECONDS', 'LOGPAS_TEST_CRASH_AT', 'LOGPAS_TEST_READ_ERROR', 'LOGPAS_TEST_SYNC_ERROR',
                     'LOGPAS_TEST_PRIVACY_ERROR', 'LOGPAS_TEST_PRIVACY_REPORT', 'LOGPAS_TEST_CLOCK_FILE', 'LOGPAS_TEST_PAUSE_AT', 'LOGPAS_TEST_SAVE_FAULT',
                     'LOGPAS_TEST_EXPORT_FAULT', 'LOGPAS_TEST_INPUT_SIGNAL_AT', 'LOGPAS_TEST_INPUT_SIGNAL', 'LOGPAS_TEST_MLOCK_ERROR']:
            self.env.pop(name, None)
        self.terminals = []

    def tearDown(self):
        try:
            for terminal in self.terminals:
                if terminal.process.poll() is None:
                    terminal.process.send_signal(signal.SIGTERM)
                    try:
                        terminal.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        terminal.process.kill()
                        terminal.process.wait(timeout=5)
                    os.close(terminal.master)
                    os.close(terminal.slave)
        finally:
            try:
                self.stop_agent()
            finally:
                reports = []
                for pattern in ['asan.*', 'ubsan.*']:
                    for report in self.root.glob(pattern):
                        data = report.read_text(errors='replace')
                        if data:
                            reports.append(data)
                self.temp.cleanup()
                self.assertFalse(reports, '\n'.join(reports))

    def stop_agent(self):
        # Identify only sockets in this test's private runtime directory.
        processes = {}
        identified, unreachable = set(), set()
        paths = list(self.runtime.glob('logpas/*.sock')) + list(self.runtime.glob('logpas/*.ctl'))
        for path in paths:
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(0.5)
                    client.connect(str(path))
                    pid = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.ECONNREFUSED):
                    unreachable.add(path.stem)
                continue
            identity = process_identity(pid)
            identified.add(path.stem)
            if identity is not None:
                processes[pid] = identity
        for pid, identity in processes.items():
            try:
                if process_identity(pid) == identity:
                    os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

        def remaining():
            return [pid for pid, identity in processes.items() if process_identity(pid) == identity]

        # A socket can disappear before C++/sanitizer exit handlers finish.
        # Wait for the processes, not the paths, before reading their reports.
        end = time.monotonic() + 10
        while remaining() and time.monotonic() < end:
            time.sleep(0.02)
        stuck = remaining()
        if stuck:
            for pid in stuck:
                try:
                    if process_identity(pid) == processes[pid]:
                        os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            end = time.monotonic() + 2
            while remaining() and time.monotonic() < end:
                time.sleep(0.02)
            self.fail('session agent did not exit after SIGTERM; forced termination: ' + str(stuck))
        self.assertFalse(unreachable - identified,
                         'cannot confirm test agent termination: ' + str(sorted(unreachable - identified)))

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

    def finish_entry(self, terminal, password='new-secret', timeout=15):
        terminal.expect('Entry password: ')
        terminal.send(password)
        terminal.expect('Repeat entry password: ')
        terminal.send(password)
        return terminal.finish(timeout=timeout)

    def rpc(self, command, ticket=0, authenticated=False, fields=None, timeout=120,
            inherit=False, by_number=False, table=False, scope='', selection=0,
            keep_login=False, keep_password=False, columns=100, revision=bytes(32)):
        fields = fields or [b''] * 6
        path = next(self.runtime.glob('logpas/*-v7.sock'))
        options = int(authenticated) | (2 if inherit else 0) | (4 if by_number else 0) | (8 if table else 0) | (16 if keep_login else 0) | (32 if keep_password else 0)
        frame = struct.pack('<IIIIQ', 0x4c505337, command, timeout, options, ticket)
        frame += b''.join(struct.pack('<I', len(value)) + value for value in list(fields) + [scope.encode()])
        frame += struct.pack('<IQ', columns, selection)
        self.assertEqual(len(revision), 32)
        frame += revision
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(str(path))
            client.sendall(frame)
            def receive(size):
                data = b''
                while len(data) < size:
                    chunk = client.recv(size - len(data))
                    if not chunk:
                        raise AssertionError('truncated RPC response')
                    data += chunk
                return data
            magic, result, flags, token, epoch, selected = struct.unpack('<IIIQQQ', receive(36))
            self.assertEqual(magic, 0x4c505337)
            revision = receive(32)
            self.last_auth_epoch, self.last_selection = epoch, selected
            message = receive(struct.unpack('<I', receive(4))[0])
            payload = receive(struct.unpack('<I', receive(4))[0])
            return RpcResponse((result, flags, token, message, payload), epoch, selected, revision)

    def test_pending_command_reauthenticates_after_timeout(self):
        self.unlock(timeout=2)
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'expired-pending', 'user'])
        terminal.expect('Entry password: ')
        time.sleep(2.5)
        terminal.send('entry-secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('entry-secret')
        terminal.expect('Master password (session locked or expired): ')
        self.assertEqual(self.vault.read_bytes(), original)
        terminal.send(MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)

    def test_recovery_confirmation_has_its_own_deadline(self):
        (self.vault_dir / 'vault.enc.bak').write_bytes(self.vault.read_bytes())
        self.unlock(timeout=2)
        terminal = self.terminal(['--recover'])
        terminal.expect('Type RESTORE: ')
        time.sleep(2.5)
        terminal.send('RESTORE')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)

    def test_server_uses_shared_auth_and_never_returns_a_key(self):
        self.unlock()
        result, flags, ticket, message, payload = self.rpc(1)
        self.assertEqual(result, 0)
        self.assertTrue(ticket)
        self.assertEqual(payload, b'')
        for command in [17, 18]:  # all, export share the active session
            result, _, _, _, payload = self.rpc(command, ticket=ticket)
            self.assertEqual(result, 0)
            self.assertIn(b'legacy-secret', payload)
        result, _, _, _, payload = self.rpc(11, ticket=ticket, fields=[b'missing', b'', b'', b'', b'', b''])
        self.assertEqual(result, 2)
        self.assertEqual(payload, b'')
        result, _, _, _, payload = self.rpc(12, ticket=ticket, fields=[b'legacy-site', b'', b'', b'', b'', b''])
        self.assertEqual(result, 0)
        self.assertIn(b'legacy-secret', payload)
        self.assertNotEqual(len(payload), 32)

    def test_slow_request_does_not_pin_the_key(self):
        self.unlock(timeout=2)
        path = next(self.runtime.glob('logpas/*-v7.sock'))
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(path))
            pid = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
            header = struct.pack('<IIIIQ', 0x4c505337, 1, 120, 0, 0)
            for value in header[:4]:
                try:
                    client.sendall(bytes([value]))
                except BrokenPipeError:
                    break
                time.sleep(0.8)
            status = Path('/proc/{}/status'.format(pid))
            if status.exists():
                locked = next(line for line in status.read_text().splitlines() if line.startswith('VmLck:'))
                self.assertEqual(int(locked.split()[1]), 0, locked)
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_uncertain_clipboard_write_still_gets_cleanup(self):
        self.unlock()
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        helper.write_text(original + '\nif "-o" not in sys.argv: sys.exit(1)\n')
        result = self.command(['--cp', 'legacy-site'])
        self.assertEqual(result.returncode, 1)
        self.assertEqual((self.root / 'clipboard').read_text(), 'legacy-secret')
        helper.write_text(original)
        self.assertEqual(self.command(['--lock']).returncode, 0)
        self.assertEqual((self.root / 'clipboard').read_text(), '')

    def test_clipboard_cleanup_retries_after_a_transient_failure(self):
        self.unlock()
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        self.assertEqual(self.command(['--cp', 'legacy-site']).returncode, 0)
        helper.write_text(original.replace("if '-o' in sys.argv:", "if '-o' in sys.argv:\n    sys.exit(1)"))
        result = self.command(['--lock'])
        self.assertEqual(result.returncode, 0)
        self.assertIn('not confirmed', result.stdout)
        helper.write_text(original)
        end = time.monotonic() + 4
        while (self.root / 'clipboard').read_text() and time.monotonic() < end:
            time.sleep(0.1)
        self.assertEqual((self.root / 'clipboard').read_text(), '')

    def test_post_rename_sync_error_has_a_distinct_outcome(self):
        terminal = self.auth(['--add', 'sync-site', 'user', '--no-cache'], LOGPAS_TEST_SYNC_ERROR='1')
        code, output = self.finish_entry(terminal)
        self.assertEqual(code, 3, output)
        self.assertIn('vault was replaced', output)
        code, listing = self.auth(['--list', '--no-cache']).finish()
        self.assertEqual(code, 0, listing)
        self.assertIn('sync-site', listing)

    def test_schema_and_import_resource_limits(self):
        source = self.root / 'invalid.json'
        original = self.vault.read_bytes()
        invalid = [
            '{"entries":[],"entries":[]}',
            '{"entries":[],"unexpected":1}',
            '{"entries":[{"site":"a","site":"b","login":"u","password":"p"}]}',
            '{"entries":[{"site":"a","login":"u","password":"p","extra":"x"}]}',
            '{"entries":' + '[' * 20 + ']' * 20 + '}',
        ]
        for data in invalid:
            source.write_text(data)
            result = self.command(['--enc', str(source)])
            self.assertEqual(result.returncode, 1)
            self.assertNotIn('stdin is not a terminal', result.stderr)
            self.assertEqual(self.vault.read_bytes(), original)
        with source.open('wb') as output:
            output.truncate(33 * 1024 * 1024)
        result = self.command(['--enc', str(source)])
        self.assertEqual(result.returncode, 1)
        self.assertIn('JSON size', result.stderr)

    def test_malformed_protocol_frames_are_bounded(self):
        self.unlock()
        path = next(self.runtime.glob('logpas/*-v7.sock'))
        rng = random.Random(20261024)
        frames = [struct.pack('<I', 0x4c505332), struct.pack('<II', 0x4c505337, 999)]
        frames += [bytes(rng.randrange(256) for _ in range(rng.randrange(1, 80))) for _ in range(24)]
        for frame in frames:
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(4)
                client.connect(str(path))
                client.sendall(frame)
                client.shutdown(socket.SHUT_WR)
                response = client.recv(4096)
                self.assertTrue(response)
                self.assertNotIn(b'legacy-secret', response)
            time.sleep(0.02)
        self.assertEqual(self.command(['--list']).returncode, 0)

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
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'pending-site', 'user'])
        terminal.expect('Entry password: ')
        self.assertEqual(self.command(['--lock']).returncode, 0)
        terminal.send('pending-secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('pending-secret')
        terminal.expect('Master password (session locked or expired): ')
        self.assertEqual(self.vault.read_bytes(), original)
        terminal.send(MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.command(['--list']).returncode, 0)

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
        terminal = self.terminal(['--del', 'legacy-site'])
        terminal.expect('Delete this record? [y/N]: ')
        terminal.send('y')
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

    def test_shared_authentication_and_master_password_change(self):
        self.unlock()
        result = self.command(['--all'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('legacy-secret', result.stdout)
        self.assertEqual(self.command(['--dec']).returncode, 0)
        self.assertEqual(json.loads((self.vault_dir / 'vault.json').read_text())['entries'][0]['site'], 'legacy-site')
        self.assertEqual(self.command(['--del', 'missing-site']).returncode, 1)
        terminal = self.terminal(['--passwd'])
        terminal.expect('New master password: ')
        terminal.send('changed-master')
        terminal.expect('Repeat new master password: ')
        terminal.send('changed-master')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.command(['--lock']).returncode, 0)
        self.assertEqual(self.auth(['--list'], 'changed-master').finish()[0], 0)
        self.assertEqual(self.auth(['--all', '--no-cache'], MASTER).finish()[0], 1)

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
            self.stop_agent()
            self.vault.write_bytes(original)
            terminal = self.auth(['--add', 'crash-site', 'user', '--no-cache'], LOGPAS_TEST_CRASH_AT=point)
            code, output = self.finish_entry(terminal)
            self.assertNotEqual(code, 0, output)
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
        self.stop_agent()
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
