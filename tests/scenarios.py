#!/usr/bin/env python3
"""Adversarial user scenarios. Only synthetic /tmp vaults and fake clipboards.

Run separately from the baseline suite:
    python3 tests/scenarios.py /path/to/logpas_test
Failures are deliberately not hidden as expected failures.
"""
import concurrent.futures
import ctypes.util
import fcntl
import itertools
import json
import os
from pathlib import Path
import random
import resource
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import time
import unittest
from unittest import mock

# The fixture consumes the executable argument and redirects only the test app.
import regressions as base
from wayland_mock import Compositor


class Scenarios(base.Regressions):
    def pending_terminal_input(self, terminal):
        flags = fcntl.fcntl(terminal.slave, fcntl.F_GETFL)
        try:
            fcntl.fcntl(terminal.slave, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            try:
                return os.read(terminal.slave, 4096)
            except BlockingIOError:
                return b''
        finally:
            fcntl.fcntl(terminal.slave, fcntl.F_SETFL, flags)

    def assert_failed_form_drained(self, terminal, error, expected_code=1):
        self.assertEqual(terminal.process.wait(timeout=15), expected_code)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        self.assertEqual(self.pending_terminal_input(terminal), b'')
        code, output = terminal.finish()
        self.assertEqual(code, expected_code, output)
        self.assertIn(error, output)
        self.assertNotIn('AUDIT-TRAILING-SECRET', output)

    def test_invalid_utf8_cli_fields_preserve_vault_and_backup(self):
        self.unlock()
        original = self.vault.read_bytes()
        backup = self.vault_dir / 'vault.enc.bak'
        backup.write_bytes(original)
        for command in ['--add', '--upd']:
            for field in ['site', 'login', 'password']:
                with self.subTest(command=command, field=field):
                    site = 'new-site' if command == '--add' else 'legacy-site'
                    login = 'user'
                    password = b'valid-secret'
                    if field == 'site':
                        site = os.fsdecode(b'invalid-\xff-site')
                    elif field == 'login':
                        login = os.fsdecode(b'invalid-\xff-login')
                    else:
                        password = b'invalid-\xff-secret'
                    terminal = self.terminal([command, site, login])
                    if command == '--upd' and field == 'site':
                        code, output = terminal.finish()
                        self.assertEqual(code, 1, output)
                        self.assertEqual(self.vault.read_bytes(), original)
                        self.assertEqual(backup.read_bytes(), original)
                        continue
                    terminal.expect('Entry password: ')
                    terminal.send_bytes(password + b'\n')
                    terminal.expect('Repeat entry password: ')
                    terminal.send_bytes(password + b'\n')
                    code, output = terminal.finish()
                    self.assertEqual(code, 1, output)
                    self.assertIn('valid UTF-8', output)
                    self.assertEqual(self.vault.read_bytes(), original)
                    self.assertEqual(backup.read_bytes(), original)
                    self.assertIn('legacy-site', self.assert_ok(self.command(['--list'])))

    def test_invalid_utf8_import_is_rejected_by_cli_and_agent(self):
        self.unlock()
        original = self.vault.read_bytes()
        source = self.root / 'invalid-utf8.json'
        # Some malformed scalar encodings pass PropertyTree's byte parser.
        # Validation must reject them on the server as well as in the CLI.
        for value in [b'\xc0\xaf', b'\xed\xa0\x80', b'\xf4\x90\x80\x80']:
            document = b'{"entries":[{"site":"a","login":"u","password":"' + value + b'"}]}'
            source.write_bytes(document)
            result = self.command(['--enc', str(source)])
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn('valid UTF-8', result.stderr)
            self.rpc(1)
            response = self.rpc(7, ticket=self.last_auth_epoch, authenticated=True,
                                fields=[b'', b'', base.MASTER.encode(), b'new-master', b'', document])
            self.assertEqual(response[0], 2, response)
            self.assertIn(b'valid UTF-8', response[3])
            self.assertEqual(self.vault.read_bytes(), original)
            self.assertFalse((self.vault_dir / 'vault.enc.bak').exists())

    def test_master_password_bytes_remain_compatible(self):
        self.vault.unlink()
        password = b'audit-master-\xff'
        terminal = self.terminal(['--init'])
        terminal.expect('New master password: ')
        terminal.send_bytes(password + b'\n')
        terminal.expect('Repeat new master password: ')
        terminal.send_bytes(password + b'\n')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.vault.read_bytes()[:7], b'LPASS01')
        self.assert_ok(self.command(['--lock']))
        terminal = self.terminal(['--list'])
        terminal.expect('Master password: ')
        terminal.send_bytes(password + b'\n')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)

    def test_mismatched_master_discards_pasted_tail(self):
        self.vault.unlink()
        terminal = self.terminal(['--init'])
        terminal.expect('New master password: ')
        terminal.send_bytes(b'first\nsecond\nAUDIT-TRAILING-SECRET\n')
        self.assert_failed_form_drained(terminal, 'password mismatch')
        self.assertFalse(self.vault.exists())

    def test_empty_master_discards_pasted_tail(self):
        self.vault.unlink()
        terminal = self.terminal(['--init'])
        terminal.expect('New master password: ')
        terminal.send_bytes(b'\n\nAUDIT-TRAILING-SECRET\n')
        self.assert_failed_form_drained(terminal, 'password must not be empty')
        self.assertFalse(self.vault.exists())

    def test_mismatched_entry_discards_pasted_tail(self):
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'mismatch', 'user'])
        terminal.expect('Entry password: ')
        terminal.send_bytes(b'first\nsecond\nAUDIT-TRAILING-SECRET\n')
        self.assert_failed_form_drained(terminal, 'password mismatch')
        self.assertEqual(self.vault.read_bytes(), original)

    def test_server_error_discards_pasted_tail(self):
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'legacy-site', 'user'])
        terminal.expect('Entry password: ')
        terminal.send_bytes(b'same\nsame\nAUDIT-TRAILING-SECRET\n')
        self.assert_failed_form_drained(terminal, 'duplicate site')
        self.assertEqual(self.vault.read_bytes(), original)

    def test_cancelled_recovery_discards_pasted_tail(self):
        original = self.vault.read_bytes()
        (self.vault_dir / 'vault.enc.bak').write_bytes(original)
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send(base.MASTER)
        terminal.expect('Type RESTORE: ')
        terminal.send_bytes(b'NO\nAUDIT-TRAILING-SECRET\n')
        # Confirmation is visible; it must nevertheless discard remaining
        # input when the surrounding form is cancelled.
        self.assertEqual(terminal.process.wait(timeout=15), 1)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        self.assertEqual(self.pending_terminal_input(terminal), b'')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('recovery cancelled', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_uncertain_save_discards_pasted_tail(self):
        original = self.vault.read_bytes()
        terminal = self.auth(['--add', 'uncertain-form', 'user', '--no-cache'], LOGPAS_TEST_SYNC_ERROR='1')
        terminal.expect('Entry password: ')
        terminal.send_bytes(b'same\nsame\nAUDIT-TRAILING-SECRET\n')
        self.assert_failed_form_drained(terminal, 'vault was replaced', expected_code=3)
        self.assertNotEqual(self.vault.read_bytes(), original)
        self.assertEqual((self.vault_dir / 'vault.enc.bak').read_bytes(), original)

    def test_recovery_accepts_password_and_confirmation_in_one_paste(self):
        original = self.vault.read_bytes()
        (self.vault_dir / 'vault.enc.bak').write_bytes(original)
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send_bytes(base.MASTER.encode() + b'\nRESTORE\n')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertIn('Type RESTORE: ', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_successful_form_preserves_next_terminal_command(self):
        self.unlock()
        terminal = self.terminal(['--add', 'successful-form', 'user'])
        terminal.expect('Entry password: ')
        terminal.send_bytes(b'same\nsame\nAUDIT-NEXT-COMMAND\n')
        self.assertEqual(terminal.process.wait(timeout=15), 0)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        self.assertEqual(self.pending_terminal_input(terminal), b'AUDIT-NEXT-COMMAND\n')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)

    def test_cleanup_success_code_requires_observed_value_change(self):
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        helper.write_text(original.replace('path.write_bytes(sys.stdin.buffer.read())',
                                          'value = sys.stdin.buffer.read()\n    if value: path.write_bytes(value)'))
        for _ in range(2):
            result = self.command(['--lock'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('clipboard cleanup was not confirmed', result.stdout)
            for selection in ['clipboard', 'primary']:
                self.assertEqual((self.root / selection).read_bytes(), b'legacy-secret')
        self.assertEqual(self.command(['--show', 'legacy-site']).returncode, 1)
        helper.write_text(original)
        self.assertEqual(self.assert_ok(self.command(['--lock'])).strip(), 'vault locked')
        for selection in ['clipboard', 'primary']:
            self.assertEqual((self.root / selection).read_bytes(), b'')

    def test_copy_success_code_requires_matching_value(self):
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        helper.write_text(original.replace('path.write_bytes(sys.stdin.buffer.read())', 'sys.stdin.buffer.read()'))
        result = self.command(['--cl', 'legacy-site'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('cannot confirm clipboard write', result.stderr)
        self.assertEqual((self.root / 'clipboard').read_bytes(), b'legacy-secret')
        helper.write_text(original)
        self.assertEqual(self.assert_ok(self.command(['--lock'])).strip(), 'vault locked')
        for selection in ['clipboard', 'primary']:
            self.assertEqual((self.root / selection).read_bytes(), b'')

    def test_cleanup_readback_failure_keeps_retry(self):
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        script = original.replace("if '-o' in sys.argv:",
            "fault = root / ('read-fault-' + selection)\nif '-o' in sys.argv:\n    if fault.exists():\n        fault.unlink()\n        sys.exit(1)")
        script = script.replace('path.write_bytes(sys.stdin.buffer.read())',
            'path.write_bytes(sys.stdin.buffer.read())\n    fault.touch()')
        helper.write_text(script)
        result = self.command(['--lock'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('clipboard cleanup was not confirmed', result.stdout)
        for selection in ['clipboard', 'primary']:
            self.assertEqual((self.root / selection).read_bytes(), b'')
        helper.write_text(original)
        self.assertEqual(self.assert_ok(self.command(['--lock'])).strip(), 'vault locked')

    def test_cleanup_preserves_replacement_observed_after_write(self):
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        helper.write_text(original.replace('path.write_bytes(sys.stdin.buffer.read())',
                                          "path.write_bytes(sys.stdin.buffer.read() or b'user-replacement')"))
        self.assertEqual(self.assert_ok(self.command(['--lock'])).strip(), 'vault locked')
        for selection in ['clipboard', 'primary']:
            self.assertEqual((self.root / selection).read_bytes(), b'user-replacement')

    def test_fixture_waits_for_agent_and_late_shutdown_report(self):
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        pid = self.agent_pid()
        helper = self.root / 'fakebin/xclip'
        # Emit a synthetic report after the former three-second wait. Only
        # this known sentinel is removed; actual sanitizer reports remain.
        report = self.root / 'asan.audit-late-shutdown'
        helper.write_text('''#!/usr/bin/python3
import os, sys, time
from pathlib import Path
root = Path(os.environ['LOGPAS_TEST_HOME'])
counter = root / 'shutdown-read-count'
count = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(count))
time.sleep(1.65)
if count >= 2:
    (root / 'asan.audit-late-shutdown').write_text('synthetic late shutdown report')
sys.exit(1)
''')
        try:
            self.stop_agent()
            self.assertIsNone(base.process_identity(pid))
            self.assertEqual(report.read_text(), 'synthetic late shutdown report')
        finally:
            if report.exists():
                report.unlink()

    def test_fixture_rejects_unreachable_agent_endpoints(self):
        directory = self.runtime / 'logpas'
        directory.mkdir(mode=0o700, exist_ok=True)
        paths = [directory / 'unreachable.sock', directory / 'unreachable.ctl']
        for path in paths:
            path.touch(mode=0o600)
        try:
            with mock.patch.object(base.socket, 'socket') as factory:
                factory.return_value.__enter__.return_value.connect.side_effect = socket.timeout('simulated busy endpoint')
                with self.assertRaisesRegex(AssertionError, 'cannot confirm test agent termination'):
                    self.stop_agent()
        finally:
            for path in paths:
                path.unlink()

    def agent_pid(self):
        path = next(self.runtime.glob('logpas/*.sock'))
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(path))
            return struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]

    def setup_clock(self):
        self.env['LOGPAS_TEST_CLOCK_FILE'] = str(self.root / 'clock-offset')
        self.advance_clock(0)

    def advance_clock(self, seconds):
        temporary = self.root / 'clock-offset.tmp'
        temporary.write_text(str(seconds))
        temporary.replace(self.root / 'clock-offset')

    def test_cli_and_agent_disable_process_memory_dumps(self):
        self.env['LOGPAS_TEST_PRIVACY_REPORT'] = '1'
        terminal = self.auth(['--list'])
        cli_pid = terminal.process.pid
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        agent_pid = self.agent_pid()
        self.assertNotEqual(cli_pid, agent_pid)
        for pid in [cli_pid, agent_pid]:
            self.assertEqual((self.root / ('privacy-' + str(pid))).read_text().strip(), '0')

    def test_privacy_failure_prevents_storage_and_secret_input(self):
        shutil.rmtree(self.vault_dir)
        result = self.command(['--init'], LOGPAS_TEST_PRIVACY_ERROR='1')
        self.assertEqual(result.returncode, 1)
        self.assertIn('cannot disable process memory dumps', result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertFalse(self.vault_dir.exists())

    def test_suspend_time_expires_the_key_and_clipboard(self):
        self.setup_clock()
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        self.assertEqual((self.root / 'clipboard').read_bytes(), b'legacy-secret')
        self.advance_clock(121)
        result = self.command(['--show', 'legacy-site'])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('stdin is not a terminal', result.stderr)
        end = time.monotonic() + 5
        while (self.root / 'clipboard').read_bytes() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual((self.root / 'clipboard').read_bytes(), b'')

    def test_suspend_time_revokes_recovery_confirmation(self):
        self.setup_clock()
        (self.vault_dir / 'vault.enc.bak').write_bytes(self.vault.read_bytes())
        original = self.vault.read_bytes()
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send(base.MASTER)
        terminal.expect('Type RESTORE: ')
        self.advance_clock(31)
        terminal.send('RESTORE')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('authorization expired or was locked', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_lock_has_capacity_when_all_regular_workers_are_busy(self):
        self.unlock()
        path = next(self.runtime.glob('logpas/*.sock'))
        clients = []
        try:
            for _ in range(8):
                client = socket.socket(socket.AF_UNIX)
                client.connect(str(path))
                client.sendall(b'\x34')
                clients.append(client)
            time.sleep(0.2)
            self.assert_ok(self.command(['--lock']))
        finally:
            for client in clients:
                client.close()
        time.sleep(0.2)
        result = self.command(['--show', 'legacy-site'])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('stdin is not a terminal', result.stderr)

    def test_control_endpoint_rejects_non_lock_commands(self):
        self.unlock()
        path = next(self.runtime.glob('logpas/*.ctl'))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        for command in [1, 9, 12, 17, 18, 19, 20, 21, 22]:
            with self.subTest(command=command), socket.socket(socket.AF_UNIX) as client:
                client.settimeout(4)
                client.connect(str(path))
                client.sendall(struct.pack('<II', 0x4c505337, command))
                response = b''
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                self.assertEqual(struct.unpack('<II', response[:8]), (0x4c505337, 2))
                self.assertNotIn(b'legacy-secret', response)
        self.assert_ok(self.command(['--show', 'legacy-site']))

    def test_missing_control_endpoint_does_not_claim_to_lock_a_live_agent(self):
        self.unlock()
        next(self.runtime.glob('logpas/*.ctl')).unlink()
        result = self.command(['--lock'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('locking was not confirmed', result.stderr)
        self.assertEqual(result.stdout, '')

    def test_failed_clipboard_cleanup_remains_visible_after_retry_budget(self):
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        helper = self.root / 'fakebin/xclip'
        original_helper = helper.read_text()
        helper.write_text('#!/usr/bin/python3\nimport sys\nsys.exit(1)\n')
        for _ in range(9):
            result = self.command(['--lock'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('clipboard cleanup', result.stdout)
        self.assertIn('clear it manually', result.stdout)
        self.assertEqual((self.root / 'clipboard').read_bytes(), b'legacy-secret')
        helper.write_text(original_helper)
        for selection in ['clipboard', 'primary']:
            (self.root / selection).write_bytes(b'')
        self.assertEqual(self.assert_ok(self.command(['--lock'])).strip(), 'vault locked')

    def test_expired_cleanup_keeps_only_status_until_resolution(self):
        self.setup_clock()
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        helper = self.root / 'fakebin/xclip'
        original_helper = helper.read_text()
        helper.write_text('#!/usr/bin/python3\nimport sys\nsys.exit(1)\n')
        self.advance_clock(181)
        result = self.command(['--lock'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('clear it manually', result.stdout)
        # Even beyond the idle lifetime, the non-secret failure status must
        # not disappear along with an otherwise idle agent.
        self.advance_clock(3600)
        time.sleep(0.3)
        self.assertIn('clear it manually', self.assert_ok(self.command(['--lock'])))
        helper.write_text(original_helper)
        # A confirmed new copy replaces the unknown value; its own normal
        # cleanup can now resolve the warning without deleting user content.
        terminal = self.auth(['--cl', 'legacy-site'])
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.assert_ok(self.command(['--lock'])).strip(), 'vault locked')
        self.assertEqual((self.root / 'clipboard').read_bytes(), b'')

    def test_json_breadth_is_rejected_before_tree_allocation(self):
        source = self.root / 'wide.json'
        source.write_text('{"entries":[' + ','.join(['{}'] * 2000000) + ']}')
        original = self.vault.read_bytes()
        def limit_memory():
            # ASan reserves a large virtual shadow mapping. The same input
            # and rejection are tested there without an address-space cap.
            if b'__asan_init' not in Path(base.APP).read_bytes():
                ceiling = 384 * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (ceiling, ceiling))
        result = subprocess.run([base.APP, '--enc', str(source)], env=self.env, stdin=subprocess.DEVNULL,
                                capture_output=True, preexec_fn=limit_memory, timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'10000 records budget', result.stderr)
        self.assertNotIn(b'bad_alloc', result.stderr)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_json_punctuation_inside_password_does_not_consume_structure_budget(self):
        password = '{}[],:"\\' * 8000
        self.import_entries([{'site': 'punctuation', 'login': 'user', 'password': password}])
        self.assert_ok(self.command(['--cp', 'punctuation']))
        self.assertEqual((self.root / 'clipboard').read_bytes(), password.encode())

    def test_new_import_refreshes_presence_before_requesting_current_master(self):
        self.vault.unlink()
        source = self.root / 'source.json'
        source.write_text('{"entries":[]}')
        terminal = self.terminal(['--enc', str(source)])
        terminal.expect('New master password: ')
        terminal.send('import-master')
        terminal.expect('Repeat new master password: ')
        initializer = self.terminal(['--init'])
        initializer.expect('New master password: ')
        initializer.send('other-master')
        initializer.expect('Repeat new master password: ')
        initializer.send('other-master')
        self.assertEqual(initializer.finish()[0], 0)
        snapshot = self.vault.read_bytes()
        terminal.send('import-master')
        terminal.expect('Current master password: ')
        self.assertEqual(self.vault.read_bytes(), snapshot)
        terminal.send('other-master')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count('New master password:'), 1)
        self.assert_ok(self.command(['--lock']))
        code, output = self.auth(['--list'], 'import-master').finish()
        self.assertEqual(code, 0, output)

    def test_retry_budget_does_not_prompt_for_an_unused_master_password(self):
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'retry-budget', 'user'])
        terminal.expect('Entry password: ')
        self.assert_ok(self.command(['--lock']))
        terminal.send('secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('secret')
        for _ in range(2):
            terminal.expect('Master password (session locked or expired): ')
            self.assert_ok(self.command(['--lock']))
            terminal.send(base.MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertEqual(output.count('Master password (session locked or expired):'), 2)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_failed_prompt_output_exits_before_waiting_for_a_password(self):
        master, slave = base.pty.openpty()
        attributes = termios.tcgetattr(slave)
        process = None
        try:
            with open('/dev/full', 'wb') as output:
                process = subprocess.Popen([base.APP, '--show', 'legacy-site'], env=self.env,
                                           stdin=slave, stdout=output, stderr=subprocess.PIPE)
                _, error = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 1, error)
            self.assertIn(b'cannot write stdout', error)
            self.assertEqual(termios.tcgetattr(slave), attributes)
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                process.communicate(timeout=5)
            os.close(master)
            os.close(slave)

    def assert_fresh_form_revoked(self, args, prompt, value, repeat=None, import_form=False):
        original = self.vault.read_bytes()
        if import_form:
            terminal = self.terminal(args)
            terminal.expect('Current master password: ')
            terminal.send(base.MASTER)
        else:
            terminal = self.auth(args)
        terminal.expect(prompt)
        self.assert_ok(self.command(['--lock']))
        terminal.send(value)
        if repeat:
            terminal.expect(repeat)
            terminal.send(value)
        terminal.expect('Current master password: ' if import_form else 'Master password (session locked or expired): ')
        self.assertEqual(self.vault.read_bytes(), original)
        terminal.send_bytes(b'\x04')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_lock_revokes_fresh_add_form(self):
        self.assert_fresh_form_revoked(['--add', 'pending-fresh', 'user'], 'Entry password: ',
                                       'secret', 'Repeat entry password: ')

    def test_lock_revokes_fresh_update_form(self):
        self.assert_fresh_form_revoked(['--upd', 'legacy-site', 'user'], 'Entry password: ',
                                       'secret', 'Repeat entry password: ')

    def test_lock_revokes_fresh_no_cache_form(self):
        self.assert_fresh_form_revoked(['--add', 'pending-no-cache', 'user', '--no-cache'], 'Entry password: ',
                                       'secret', 'Repeat entry password: ')

    def test_lock_revokes_fresh_delete_confirmation(self):
        self.assert_fresh_form_revoked(['--del', 'legacy-site'], 'Delete this record? [y/N]: ', 'y')

    def test_lock_revokes_fresh_master_change_form(self):
        self.assert_fresh_form_revoked(['--passwd'], 'New master password: ',
                                       'new-master', 'Repeat new master password: ')

    def test_lock_revokes_fresh_import_form(self):
        source = self.root / 'source.json'
        source.write_text('{"entries":[]}')
        self.assert_fresh_form_revoked(['--enc', str(source)], 'New master password: ',
                                       'new-master', 'Repeat new master password: ', import_form=True)

    def test_revoked_fresh_form_can_authenticate_again(self):
        terminal = self.auth(['--add', 'reauthenticated', 'user'])
        terminal.expect('Entry password: ')
        self.assert_ok(self.command(['--lock']))
        terminal.send('secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('secret')
        terminal.expect('Master password (session locked or expired): ')
        terminal.send(base.MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertIn('reauthenticated', self.assert_ok(self.command(['--list'])))

    def test_server_rejects_a_fresh_password_with_a_pre_lock_generation(self):
        self.unlock()
        self.rpc(1)
        old_epoch = self.last_auth_epoch
        original = self.vault.read_bytes()
        self.assert_ok(self.command(['--lock']))
        fields = [b'rpc-fresh', b'user', base.MASTER.encode(), b'', b'secret', b'']
        result, _, _, _, payload = self.rpc(9, ticket=old_epoch, authenticated=True, fields=fields)
        self.assertEqual(result, 1)
        self.assertEqual(payload, b'')
        self.assertEqual(self.vault.read_bytes(), original)
        new_epoch = self.last_auth_epoch
        self.assertNotEqual(old_epoch, new_epoch)
        result, _, _, message, _ = self.rpc(9, ticket=new_epoch, authenticated=True, fields=fields)
        self.assertEqual(result, 0, message)
        self.assertIn('rpc-fresh', self.assert_ok(self.command(['--list'])))

    def test_locked_agent_keeps_fresh_form_challenge_alive(self):
        terminal = self.auth(['--add', 'slow-form', 'user'])
        terminal.expect('Entry password: ')
        time.sleep(2.5)  # Formerly a locked agent exited after two seconds.
        terminal.send('secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('secret')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)

    def assert_new_vault_form_revoked(self, importing):
        self.vault.unlink()
        source = self.root / 'source.json'
        source.write_text('{"entries":[]}')
        terminal = self.terminal(['--enc', str(source)] if importing else ['--init'])
        terminal.expect('New master password: ')
        terminal.send('before-lock')
        terminal.expect('Repeat new master password: ')
        self.assert_ok(self.command(['--lock']))
        terminal.send('before-lock')
        terminal.expect('New master password: ')
        self.assertFalse(self.vault.exists())
        terminal.send('after-lock')
        terminal.expect('Repeat new master password: ')
        terminal.send('after-lock')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assert_ok(self.command(['--lock']))
        code, output = self.auth(['--list'], 'after-lock').finish()
        self.assertEqual(code, 0, output)

    def test_lock_revokes_pending_init(self):
        self.assert_new_vault_form_revoked(importing=False)

    def test_lock_revokes_pending_import_to_new_vault(self):
        self.assert_new_vault_form_revoked(importing=True)

    def test_cancelled_request_waiting_for_file_lock_does_not_commit(self):
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'cancelled-while-busy', 'user'])
        terminal.expect('Entry password: ')
        terminal.send('secret')
        terminal.expect('Repeat entry password: ')
        with (self.vault_dir / 'vault.lock').open('r+') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            terminal.send('secret')
            time.sleep(0.35)
            terminal.process.send_signal(signal.SIGINT)
            code, output = terminal.finish()
            self.assertEqual(code, 130, output)
            self.assertIn('outcome is unknown', output)
            self.assertEqual(self.vault.read_bytes(), original)
        # A second mutation waits for the abandoned worker to leave the lock
        # queue; even if it wins the lock first, it cannot resurrect the add.
        result, _, _, message, _ = self.cached_rpc(9, 'after-cancel', 'user', 'secret')
        self.assertEqual(result, 0, message)
        listing = self.assert_ok(self.command(['--list']))
        self.assertNotIn('cancelled-while-busy', listing)
        self.assertIn('after-cancel', listing)

    def assert_cancel_during_save(self, phase, saved):
        self.env['LOGPAS_TEST_PAUSE_AT'] = phase
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'interrupted-save', 'user'])
        terminal.expect('Entry password: ')
        terminal.send('secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('secret')
        end = time.monotonic() + 8
        while not (self.root / 'save-paused').exists() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertTrue((self.root / 'save-paused').exists(), terminal.output)
        terminal.process.send_signal(signal.SIGINT)
        code, output = terminal.finish()
        self.assertEqual(code, 130, output)
        self.assertIn('outcome is unknown', output)
        (self.root / 'save-resume').touch()
        # Reading takes the same file lock, so the interrupted save finishes
        # before we check the contents rather than relying on a fixed sleep.
        listing = self.assert_ok(self.command(['--list']))
        self.assertEqual('interrupted-save' in listing, saved)
        self.assertEqual(self.vault.read_bytes() == original, not saved)
        self.assertFalse(list(self.vault_dir.glob('vault.tmp.*')))

    def test_cancel_before_backup_preserves_original(self):
        self.assert_cancel_during_save('temp-synced', saved=False)

    def test_cancel_after_backup_finishes_atomic_save_and_warns(self):
        self.assert_cancel_during_save('before-replace', saved=True)

    def test_show_escapes_terminal_controls_and_preserves_raw_copy(self):
        password = '\x1b]52;c;U1lOVEhFVElDLU9OTFk=\x07\r\n\t\x00\x7f\u009b\\🔐'
        self.import_entries([{'site': 'controls', 'login': 'user', 'password': password}])
        expected = r'\x1b]52;c;U1lOVEhFVElDLU9OTFk=\x07\r\n\t\x00\x7f\u009b\\🔐'
        self.assertEqual(self.assert_ok(self.command(['--show', 'controls'])), 'user\n' + expected + '\n')
        terminal = self.terminal(['--show', 'controls'])
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertNotIn('\x1b', output)
        self.assertNotIn('\x07', output)
        self.assert_ok(self.command(['--cp', 'controls']))
        self.assertEqual((self.root / 'clipboard').read_bytes(), password.encode())
        self.assert_ok(self.command(['--lock']))
        self.assertEqual((self.root / 'clipboard').read_bytes(), b'')

    def test_xsel_rejects_nul_before_touching_either_selection(self):
        self.import_entries([{'site': 'nul', 'login': 'user', 'password': 'before\x00after'}])
        self.stop_agent()
        helper = self.root / 'fakebin/xclip'
        # Model the real xsel bug. Its successful write would store a prefix.
        script = helper.read_text().replace("'primary' in sys.argv", "'--primary' in sys.argv").replace("'-o' in sys.argv", "'--output' in sys.argv")
        script = script.replace('sys.stdin.buffer.read()', "sys.stdin.buffer.read().split(b'\\x00')[0]")
        helper.unlink()
        helper = self.root / 'fakebin/xsel'
        helper.write_text(script)
        helper.chmod(0o700)
        self.env['PATH'] = str(helper.parent)
        self.unlock()
        for selection in ['clipboard', 'primary']:
            (self.root / selection).write_bytes(b'user-value')
        result = self.command(['--cp', 'nul'])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('xsel cannot copy', result.stderr)
        self.assert_ok(self.command(['--lock']))
        for selection in ['clipboard', 'primary']:
            self.assertEqual((self.root / selection).read_bytes(), b'user-value')

    def test_stdout_failure_is_reported_for_results_and_early_commands(self):
        self.unlock()
        for args in [['--show', 'legacy-site'], ['--list'], ['--help'], ['--ver'], ['--gen', '32'], ['--lock']]:
            with self.subTest(args=args), open('/dev/full', 'wb') as output:
                result = subprocess.run([base.APP] + args, env=self.env, stdin=subprocess.DEVNULL,
                                        stdout=output, stderr=subprocess.PIPE, timeout=15)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b'cannot write stdout', result.stderr)

    def test_closed_stdout_pipe_is_reported(self):
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            result = subprocess.run([base.APP, '--gen', '32'], env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=write_fd, stderr=subprocess.PIPE, timeout=15)
        finally:
            os.close(write_fd)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'cannot write stdout', result.stderr)

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def import_entries(self, entries, master=base.MASTER, existing=True):
        source = self.root / 'source.json'
        source.write_text(json.dumps({'entries': entries}, ensure_ascii=False))
        unlocked = 'Vault unlocked:' in self.command(['--status']).stdout
        terminal = self.terminal(['--enc', str(source)])
        if existing and not unlocked:
            terminal.expect('Current master password: ', timeout=90)
            terminal.send(base.MASTER)
        terminal.expect('New master password: ')
        terminal.send(master)
        terminal.expect('Repeat new master password: ')
        terminal.send(master)
        code, output = terminal.finish(timeout=90)
        self.assertEqual(code, 0, output)

    def change_master(self, new='changed-master'):
        terminal = (self.terminal(['--passwd']) if 'Vault unlocked:' in self.command(['--status']).stdout
                    else self.auth(['--passwd']))
        terminal.expect('New master password: ')
        terminal.send(new)
        terminal.expect('Repeat new master password: ')
        terminal.send(new)
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)

    def cached_rpc(self, command, site='', login='', password=''):
        result, _, ticket, message, _ = self.rpc(1)
        self.assertEqual(result, 0, message)
        revision = bytes(32)
        if command in [10, 11]:
            preview = self.rpc(21, ticket=ticket, fields=[site.encode(), b'', b'', b'', b'', b''])
            if preview[0] != 0:
                return preview
            revision = preview.entry_revision
        return self.rpc(command, ticket=ticket, fields=[site.encode(), login.encode(), b'', b'', password.encode(), b''], revision=revision)

    def assert_model(self, model):
        result, _, _, message, payload = self.cached_rpc(16)
        self.assertEqual(result, 0, message)
        self.assertEqual(set(payload.decode().splitlines()), set(model))
        for site, (login, password) in model.items():
            result, _, _, message, payload = self.cached_rpc(12, site)
            self.assertEqual(result, 0, message)
            self.assertEqual(payload.decode(), login.replace('\\', '\\\\') + '\n' + password.replace('\\', '\\\\') + '\n')

    def test_help_and_version_have_no_storage_side_effects(self):
        shutil.rmtree(self.vault_dir)
        for args in [['--help'], ['--ver']]:
            self.assert_ok(self.command(args))
            self.assertFalse(self.vault_dir.exists())
            self.assertFalse(list(self.runtime.iterdir()))

    def test_empty_vault_full_lifecycle(self):
        self.vault.unlink()
        terminal = self.terminal(['--init'])
        terminal.expect('New master password: ')
        terminal.send(base.MASTER)
        terminal.expect('Repeat new master password: ')
        terminal.send(base.MASTER)
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual(self.assert_ok(self.command(['--list', '--plain'])), '')
        self.assertEqual(self.assert_ok(self.command(['--srch', 'anything', '--plain'])), '')
        self.assertEqual(self.finish_entry(self.terminal(['--add', 'only', 'user']))[0], 0)
        terminal = self.terminal(['--del', 'only'])
        terminal.expect('Delete this record? [y/N]: ')
        terminal.send('y')
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual(json.loads(self.assert_ok(self.command(['--all']))), {'entries': []})
        self.assert_ok(self.command(['--lock']))
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_unicode_spaces_punctuation_and_case_sensitive_sites(self):
        self.unlock()
        model = {'legacy-site': ('legacy-user', 'legacy-secret')}
        for site, login, password in [
            ('Почта.example/вход', 'Иван Петров', 'Секрет🔑"\\<>$`'),
            ('space site', 'space user', ' spaced password '),
            ('Example.COM', 'UPPER', 'case-one'), ('example.com', 'lower', 'case-two'),
            ('site;$(touch nope)', 'user|&<>', '";$(echo unsafe)`'),
        ]:
            code, output = self.finish_entry(self.terminal(['--add', site, login]), password)
            self.assertEqual(code, 0, output)
            model[site] = (login, password)
        self.assert_model(model)
        search = self.assert_ok(self.command(['--srch', 'example']))
        self.assertIn('example.com', search)
        self.assertNotIn('Example.COM', search)
        self.assertFalse((self.root / 'nope').exists())

    def test_duplicate_and_missing_mutations_preserve_ciphertext(self):
        self.unlock()
        original = self.vault.read_bytes()
        code, output = self.finish_entry(self.terminal(['--add', 'legacy-site', 'other']))
        self.assertEqual(code, 1, output)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertEqual(self.command(['--upd', 'missing', 'other']).returncode, 1)
        for args in [['--show', 'missing'], ['--cp', 'missing'], ['--cl', 'missing']]:
            self.assertEqual(self.command(args).returncode, 1)
            self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse((self.root / 'clipboard').exists())

    def test_invalid_metadata_is_rejected_without_saving(self):
        self.unlock()
        original = self.vault.read_bytes()
        for site, login in [('bad\nsite', 'user'), ('site', 'bad\tlogin'), ('bad\x1bsite', 'user'),
                            ('site', 'bad\x7flogin'), ('x' * 4097, 'user'), ('site', 'x' * 4097)]:
            code, output = self.finish_entry(self.terminal(['--add', site, login]))
            self.assertEqual(code, 1, output)
            self.assertEqual(self.vault.read_bytes(), original)

    def test_metadata_boundary_4096_bytes_roundtrips(self):
        self.unlock()
        site, login = 's' * 4096, 'u' * 4096
        code, output = self.finish_entry(self.terminal(['--add', site, login]))
        self.assertEqual(code, 0, output)
        shown = self.assert_ok(self.command(['--show', site]))
        self.assertEqual(shown, login + '\nnew-secret\n')

    def test_empty_or_mismatched_entry_password_never_saves(self):
        self.unlock()
        original = self.vault.read_bytes()
        for first, second in [('', ''), ('one', 'two')]:
            terminal = self.terminal(['--add', 'rejected', 'user'])
            terminal.expect('Entry password: ')
            terminal.send(first)
            terminal.expect('Repeat entry password: ')
            terminal.send(second)
            code, output = terminal.finish()
            self.assertEqual(code, 1, output)
            self.assertEqual(self.vault.read_bytes(), original)

    def test_rejected_initial_master_never_creates_vault(self):
        self.vault.unlink()
        for first, second in [('', ''), ('one', 'two')]:
            terminal = self.terminal(['--init'])
            terminal.expect('New master password: ')
            terminal.send(first)
            terminal.expect('Repeat new master password: ')
            terminal.send(second)
            code, output = terminal.finish()
            self.assertEqual(code, 1, output)
            self.assertFalse(self.vault.exists())

    def test_failed_password_change_preserves_master_and_vault(self):
        original = self.vault.read_bytes()
        for current, new, repeat in [(base.MASTER, '', ''), (base.MASTER, 'one', 'two'), ('wrong', 'new', 'new')]:
            self.assert_ok(self.command(['--lock']))
            terminal = self.auth(['--passwd'], current)
            if current == 'wrong':
                code, output = terminal.finish()
                self.assertEqual(code, 1, output)
                self.assertNotIn('New master password:', output)
                self.assertEqual(self.vault.read_bytes(), original)
                continue
            terminal.expect('New master password: ')
            terminal.send(new)
            terminal.expect('Repeat new master password: ')
            terminal.send(repeat)
            self.assertEqual(terminal.finish()[0], 1)
            self.assertEqual(self.vault.read_bytes(), original)
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_delete_confirmation_mismatch_and_wrong_master(self):
        original = self.vault.read_bytes()
        for first, repeat in [(base.MASTER, 'wrong'), ('wrong', 'wrong')]:
            self.assert_ok(self.command(['--lock']))
            terminal = self.auth(['--del', 'legacy-site'], first)
            if first == base.MASTER:
                terminal.expect('Delete this record? [y/N]: ')
                terminal.send(repeat)
            self.assertEqual(terminal.finish()[0], 1)
            self.assertEqual(self.vault.read_bytes(), original)

    def test_new_vault_import_without_existing_master(self):
        self.vault.unlink()
        self.import_entries([{'site': 'new-import', 'login': 'user', 'password': 'secret'}], existing=False)
        self.assertIn('new-import', self.assert_ok(self.command(['--list'])))
        self.assertFalse((self.vault_dir / 'vault.enc.bak').exists())

    def test_empty_import_and_empty_export_roundtrip(self):
        self.import_entries([])
        self.assert_ok(self.command(['--dec']))
        self.assertEqual(json.loads((self.vault_dir / 'vault.json').read_text()), {'entries': []})
        self.assertEqual(self.assert_ok(self.command(['--list', '--plain'])), '')

    def test_import_escaped_password_roundtrips_exactly(self):
        password = 'new\nline\tquote"slash\\nul\0emoji🔐'
        self.import_entries([{'site': 'escaped', 'login': 'user', 'password': password}])
        self.assertEqual(self.assert_ok(self.command(['--show', 'escaped'])), 'user\nnew\\nline\\tquote"slash\\\\nul\\x00emoji🔐\n')
        code, output = self.auth(['--dec', '--no-cache']).finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(json.loads((self.vault_dir / 'vault.json').read_text())['entries'][0]['password'], password)

    def test_import_password_boundary_65536_and_clipboard(self):
        password = 'x' * 65536
        self.import_entries([{'site': 'large-password', 'login': 'user', 'password': password}])
        self.assertEqual(self.assert_ok(self.command(['--show', 'large-password'])), 'user\n' + password + '\n')
        self.assert_ok(self.command(['--cp', 'large-password']))
        self.assertEqual((self.root / 'clipboard').read_text(), password)
        self.assert_ok(self.command(['--lock']))
        self.assertEqual((self.root / 'clipboard').read_text(), '')

    def test_invalid_import_schema_matrix_preserves_original(self):
        source = self.root / 'invalid.json'
        original = self.vault.read_bytes()
        entry = {'site': 's', 'login': 'u', 'password': 'p'}
        cases = ['', 'null', '[]', '{}', '{', '{"entries":null}', '{"entries":true}',
                 '{"entries":[1]}', '{"entries":[{}]}', '{"entries":{"x":{}}}',
                 '{"entries":[]} trailing', '{"entries":[{"site":"a","login":"b","password":"c"}]}{}']
        for field in entry:
            for bad in ['', [], {}, {'nested': 'x'}]:
                item = dict(entry, **{field: bad})
                cases.append(json.dumps({'entries': [item]}))
            item = dict(entry)
            item.pop(field)
            cases.append(json.dumps({'entries': [item]}))
        for item in [dict(entry, site='s' * 4097), dict(entry, login='u' * 4097),
                     dict(entry, password='p' * 65537), dict(entry, site='bad\0site')]:
            cases.append(json.dumps({'entries': [item]}))
        cases.append(json.dumps({'entries': [dict(entry, site=str(i)) for i in range(10001)]}))
        for data in cases:
            with self.subTest(data=data[:120]):
                source.write_text(data)
                result = self.command(['--enc', str(source)])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn('stdin is not a terminal', result.stderr)
                self.assertEqual(self.vault.read_bytes(), original)

    def test_import_nonregular_missing_and_unreadable_sources(self):
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        unreadable = self.root / 'unreadable.json'
        unreadable.write_text('{"entries":[]}')
        unreadable.chmod(0)
        try:
            for source in [self.root / 'missing', self.root, fifo, Path('/dev/null'), unreadable]:
                with self.subTest(source=source):
                    result = self.command(['--enc', str(source)])
                    self.assertEqual(result.returncode, 1)
                    self.assertIn('regular JSON file', result.stderr)
        finally:
            unreadable.chmod(0o600)

    def test_failed_export_is_reported_as_error(self):
        # A directory at the destination is a portable failure even as root.
        (self.vault_dir / 'vault.json').mkdir()
        code, output = self.auth(['--dec', '--no-cache']).finish()
        self.assertNotEqual(code, 0, 'export reported success although vault.json is a directory: ' + output)
        self.assertIn('cannot open export file:', output)
        self.assertIn(str(self.vault_dir / 'vault.json'), output)

    def test_export_write_and_flush_failures_are_reported(self):
        destination = self.vault_dir / 'vault.json'
        destination.write_bytes(b'previous-export')
        for stage in ['open', 'write', 'flush', 'close', 'replace']:
            original = self.vault.read_bytes()
            code, output = self.auth(['--dec', '--no-cache'], LOGPAS_TEST_EXPORT_FAULT=stage).finish()
            self.assertEqual(code, 1, output)
            self.assertIn('cannot ' + stage + ' export file:', output)
            self.assertEqual(self.vault.read_bytes(), original)
            self.assertEqual(destination.read_bytes(), b'previous-export')
            self.assertFalse(list(self.vault_dir.glob('vault.json.tmp.*')))

    def test_export_rejects_symlinks_and_preserves_their_targets(self):
        original = self.vault.read_bytes()
        external = self.root / 'public-export'
        external.write_bytes(b'public-marker')
        external.chmod(0o644)
        destination = self.vault_dir / 'vault.json'
        for target in [external, self.vault]:
            with self.subTest(target=target):
                destination.symlink_to(target)
                code, output = self.auth(['--dec', '--no-cache']).finish()
                self.assertEqual(code, 1, output)
                self.assertIn('cannot open export file:', output)
                self.assertEqual(self.vault.read_bytes(), original)
                self.assertEqual(external.read_bytes(), b'public-marker')
                self.assertTrue(destination.is_symlink())
                destination.unlink()

    def test_export_rejects_hard_links_and_special_files(self):
        original = self.vault.read_bytes()
        destination = self.vault_dir / 'vault.json'
        os.link(self.vault, destination)
        code, output = self.auth(['--dec', '--no-cache']).finish()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.vault.read_bytes(), original)
        destination.unlink()
        os.mkfifo(destination)
        code, output = self.auth(['--dec', '--no-cache']).finish(timeout=5)
        self.assertEqual(code, 1, output)
        self.assertIn('cannot open export file:', output)

    def test_export_atomically_replaces_regular_file_with_full_permissions(self):
        original = self.vault.read_bytes()
        destination = self.vault_dir / 'vault.json'
        for mask in [0o000, 0o077]:
            previous_mask = os.umask(mask)
            try:
                for existing in [False, True]:
                    with self.subTest(umask=oct(mask), existing=existing):
                        if destination.exists():
                            destination.unlink()
                        if existing:
                            destination.write_bytes(b'previous-export')
                            destination.chmod(0o666)
                        inode = destination.stat().st_ino if destination.exists() else None
                        code, output = self.auth(['--dec', '--no-cache']).finish()
                        self.assertEqual(code, 0, output)
                        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o777)
                        self.assertNotEqual(destination.stat().st_ino, inode)
                        self.assertEqual(json.loads(destination.read_text())['entries'][0]['password'], 'legacy-secret')
                        self.assertEqual(self.vault.read_bytes(), original)
                        self.assertFalse(list(self.vault_dir.glob('vault.json.tmp.*')))
            finally:
                os.umask(previous_mask)

    def test_wrong_entries_container_is_rejected_by_client_and_agent(self):
        self.unlock()
        original = self.vault.read_bytes()
        backup = self.vault_dir / 'vault.enc.bak'
        backup.write_bytes(original)
        for document in ['{"entries":{}}', '{"entries":{"":{"site":"s","login":"u","password":"p"}}}']:
            source = self.root / 'wrong-container.json'
            source.write_text(document)
            result = self.command(['--enc', str(source)])
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn('invalid entries array', result.stderr)
            self.rpc(1)
            response = self.rpc(7, ticket=self.last_auth_epoch, authenticated=True,
                                fields=[b'', b'', base.MASTER.encode(), b'new-master', b'', document.encode()])
            self.assertEqual(response[0], 2, response)
            self.assertIn(b'invalid entries array', response[3])
            self.assertEqual(self.vault.read_bytes(), original)
            self.assertEqual(backup.read_bytes(), original)

    def test_signals_in_both_terminal_wait_races_restore_the_terminal(self):
        original = self.vault.read_bytes()
        for phase in ['wait', 'read']:
            for number in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT]:
                with self.subTest(phase=phase, signal=number):
                    terminal = self.terminal(['--list', '--no-cache'], LOGPAS_TEST_INPUT_SIGNAL_AT=phase,
                                             LOGPAS_TEST_INPUT_SIGNAL=str(number))
                    terminal.expect('Master password: ')
                    if phase == 'read':
                        terminal.send_bytes(b'x')
                    self.assertEqual(terminal.process.wait(timeout=3), 128 + number)
                    self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
                    code, output = terminal.finish()
                    self.assertEqual(code, 128 + number, output)
                    self.assertEqual(self.vault.read_bytes(), original)

    def test_record_limit_cannot_be_bypassed_by_add(self):
        entries = [{'site': str(i), 'login': 'u', 'password': 'p'} for i in range(10000)]
        self.import_entries(entries)
        original = self.vault.read_bytes()
        code, output = self.finish_entry(self.terminal(['--add', 'overflow', 'user']), timeout=90)
        if code == 0:
            reopened = self.command(['--list'])
            self.assertNotEqual(reopened.returncode, 0)
            self.assertIn('10000', reopened.stderr)
            self.assertEqual((self.vault_dir / 'vault.enc.bak').read_bytes(), original)
            self.fail('adding record 10001 reported success and made the vault unreadable: ' + reopened.stderr)
        self.assertNotEqual(code, 0, 'adding record 10001 succeeded; parser refuses to reopen this vault: ' + output)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assert_ok(self.command(['--list']))
        # Updating an existing entry is still allowed at the record limit.
        code, output = self.finish_entry(self.terminal(['--upd', '0', 'updated-at-limit', '--by-name']), timeout=90)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.assert_ok(self.command(['--show', '0', '--by-name'])), 'updated-at-limit\nnew-secret\n')
        listing = self.assert_ok(self.command(['--list', '--plain']))
        self.assertEqual(len(listing.splitlines()), 10000)

    def test_recovery_missing_primary_restores_valid_backup(self):
        original = self.vault.read_bytes()
        backup = self.vault_dir / 'vault.enc.bak'
        backup.write_bytes(original)
        self.vault.unlink()
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send(base.MASTER)
        terminal.expect('Type RESTORE: ')
        terminal.send('RESTORE')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertEqual(backup.read_bytes(), original)
        self.assertEqual(self.auth(['--list', '--no-cache']).finish()[0], 0)

    def test_recovery_refuses_changed_files_during_confirmation(self):
        original = self.vault.read_bytes()
        backup = self.vault_dir / 'vault.enc.bak'
        for target in [backup, self.vault]:
            backup.write_bytes(original)
            self.vault.write_bytes(original)
            terminal = self.terminal(['--recover'])
            terminal.expect('Backup master password: ')
            terminal.send(base.MASTER)
            terminal.expect('Type RESTORE: ')
            target.write_bytes(original)  # ctime changes even with identical bytes.
            before = self.vault.read_bytes()
            terminal.send('RESTORE')
            code, output = terminal.finish()
            self.assertEqual(code, 1, output)
            self.assertIn('changed', output)
            self.assertEqual(self.vault.read_bytes(), before)

    def test_lock_revokes_recovery_confirmation(self):
        (self.vault_dir / 'vault.enc.bak').write_bytes(self.vault.read_bytes())
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send(base.MASTER)
        terminal.expect('Type RESTORE: ')
        self.assert_ok(self.command(['--lock']))
        original = self.vault.read_bytes()
        terminal.send('RESTORE')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('authorization expired or was locked', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_recovery_confirmation_expires_after_30_seconds(self):
        (self.vault_dir / 'vault.enc.bak').write_bytes(self.vault.read_bytes())
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send(base.MASTER)
        terminal.expect('Type RESTORE: ')
        original = self.vault.read_bytes()
        time.sleep(30.5)
        terminal.send('RESTORE')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_new_master_protects_backup_after_password_change(self):
        original = self.vault.read_bytes()
        self.change_master()
        backup = self.vault_dir / 'vault.enc.bak'
        self.assertNotEqual(backup.read_bytes(), original)
        self.assertNotEqual(backup.stat().st_ino, self.vault.stat().st_ino)
        self.assert_ok(self.command(['--lock']))
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send(base.MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('bad password', output)
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send('changed-master')
        terminal.expect('Type RESTORE: ')
        terminal.send('RESTORE')
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual(self.auth(['--list', '--no-cache'], 'changed-master').finish()[0], 0)

    def test_pending_add_after_master_change_requires_new_master(self):
        self.unlock()
        terminal = self.terminal(['--add', 'pending-new-master', 'user'])
        terminal.expect('Entry password: ')
        self.change_master()
        terminal.send('pending-secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('pending-secret')
        terminal.expect('Master password (session locked or expired): ')
        terminal.send('changed-master')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertIn('pending-secret', self.assert_ok(self.command(['--show', 'pending-new-master'])))

    def test_pending_add_rejects_old_master_after_password_change(self):
        self.unlock()
        terminal = self.terminal(['--add', 'old-master-must-fail', 'user'])
        terminal.expect('Entry password: ')
        self.change_master()
        original = self.vault.read_bytes()
        terminal.send('secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('secret')
        terminal.expect('Master password (session locked or expired): ')
        terminal.send(base.MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_no_cache_and_timeout_zero_never_unlock_following_command(self):
        for args in [['--list', '--no-cache'], ['--list', '--timeout', '0']]:
            self.assertEqual(self.auth(args).finish()[0], 0)
            self.assertEqual(self.auth(['--list']).finish()[0], 0)
            self.assert_ok(self.command(['--lock']))

    def test_timeout_option_overrides_invalid_environment(self):
        code, output = self.auth(['--list', '--timeout', '3600'], LOGPAS_CACHE_SECONDS='invalid').finish()
        self.assertEqual(code, 0, output)
        self.assert_ok(self.command(['--lock']))
        self.assertEqual(self.auth(['--list', '--no-cache'], LOGPAS_CACHE_SECONDS='invalid').finish()[0], 0)

    def test_file_lock_timeout_does_not_pin_idle_key(self):
        self.unlock(timeout=2)
        with (self.vault_dir / 'vault.lock').open('r+') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            start = time.monotonic()
            result = self.command(['--list'])
            self.assertEqual(result.returncode, 1)
            self.assertIn('busy', result.stderr)
            self.assertLess(time.monotonic() - start, 8)
            result, _, ticket, _, _ = self.rpc(1)
            self.assertEqual(result, 0)
            self.assertEqual(ticket, 0)
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_daemon_restart_loses_cache_and_preserves_vault(self):
        self.unlock()
        original = self.vault.read_bytes()
        self.stop_agent()
        self.assertEqual(self.auth(['--list']).finish()[0], 0)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_stale_socket_after_sigkill_can_be_replaced(self):
        self.unlock()
        path = next(self.runtime.glob('logpas/*.sock'))
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(path))
            pid = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
        os.kill(pid, signal.SIGKILL)
        time.sleep(0.1)
        self.assertTrue(path.exists())
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_clipboard_primary_failure_is_optional(self):
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        helper.write_text(original.replace("if '-o' in sys.argv:", "if selection == 'primary': sys.exit(1)\nif '-o' in sys.argv:"))
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        self.assertEqual((self.root / 'clipboard').read_text(), 'legacy-secret')
        helper.write_text(original)
        self.assert_ok(self.command(['--lock']))
        self.assertEqual((self.root / 'clipboard').read_text(), '')

    def test_clipboard_backend_missing_fails_without_mutating_vault(self):
        self.unlock()
        self.stop_agent()
        original = self.vault.read_bytes()
        code, output = self.auth(['--cp', 'legacy-site'], PATH=str(self.root / 'empty-bin')).finish()
        self.assertEqual(code, 1, output)
        self.assertIn('backend not found', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_lock_preserves_user_replacement_in_both_selections(self):
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        for selection in ['clipboard', 'primary']:
            (self.root / selection).write_text('user-' + selection)
        self.assert_ok(self.command(['--lock']))
        for selection in ['clipboard', 'primary']:
            self.assertEqual((self.root / selection).read_text(), 'user-' + selection)

    def native_wayland(self, **options):
        if not ctypes.util.find_library('wayland-client'):
            self.skipTest('optional libwayland-client runtime is unavailable')
        server = Compositor(self.runtime, **options)
        self.addCleanup(server.close)
        self.env['WAYLAND_DISPLAY'] = server.path.name
        # An external writer would leave this marker. Native copy must never
        # invoke either helper, including for its readback and cleanup.
        for name in ['wl-copy', 'wl-paste']:
            helper = self.root / 'fakebin' / name
            helper.write_text('#!/usr/bin/python3\nimport os\nfrom pathlib import Path\n'
                              'Path(os.environ["LOGPAS_TEST_HOME"], "unsafe-wayland-helper").touch()\n')
            helper.chmod(0o700)
        return server

    def assert_native_wayland_copy(self, **options):
        server = self.native_wayland(**options)
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        self.assertIn((False, b'legacy-secret'), server.captured)
        if server.primary:
            self.assertIn((True, b'legacy-secret'), server.captured)
        self.assertFalse((self.root / 'unsafe-wayland-helper').exists())
        self.assertFalse((self.root / 'clipboard').exists())
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'legacy-secret', path.read_bytes(), str(path))
        self.assert_ok(self.command(['--lock']))
        self.assertEqual(server.selections, [None, None])

    def test_wayland_ext_clipboard_uses_memory_and_pipe_transfers(self):
        self.assert_native_wayland_copy(protocol='ext')

    def test_wayland_wlr_clipboard_uses_memory_and_pipe_transfers(self):
        self.assert_native_wayland_copy(protocol='wlr')

    def test_wayland_wlr_v1_without_primary_is_supported(self):
        self.assert_native_wayland_copy(protocol='wlr', version=1)

    def test_wayland_preserves_user_replacement_while_clearing_primary(self):
        server = self.native_wayland()
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        server.set_selection(False, b'user-replacement')
        self.assert_ok(self.command(['--lock']))
        self.assertEqual(server.selections, [b'user-replacement', None])

    def test_wayland_large_password_and_nul_roundtrip(self):
        server = self.native_wayland()
        password = 'p' * 65535 + '\0'
        self.import_entries([{'site': 'wayland-large', 'login': 'user', 'password': password}])
        self.assert_ok(self.command(['--cp', 'wayland-large']))
        for primary in [False, True]:
            self.assertIn((primary, password.encode()), server.captured)
        self.assert_ok(self.command(['--lock']))
        self.assertEqual(server.selections, [None, None])

    def test_wayland_missing_protocol_falls_back_to_xwayland(self):
        self.native_wayland(protocol=None)
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        self.assertEqual((self.root / 'clipboard').read_bytes(), b'legacy-secret')
        self.assertFalse((self.root / 'unsafe-wayland-helper').exists())

    def test_wayland_missing_protocol_without_x11_fails_without_external_writer(self):
        self.native_wayland(protocol=None)
        (self.root / 'fakebin/xclip').unlink()
        self.env['PATH'] = str(self.root / 'fakebin')
        self.unlock()
        result = self.command(['--cp', 'legacy-site'])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('Wayland data-control unavailable', result.stderr)
        self.assertFalse((self.root / 'unsafe-wayland-helper').exists())

    def test_wayland_stalled_receiver_is_bounded_and_cleanup_can_retry(self):
        server = self.native_wayland()
        self.unlock(timeout=2)
        server.stall_reads = True
        start = time.monotonic()
        result = self.command(['--cp', 'legacy-site'])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('cannot confirm clipboard write', result.stderr)
        self.assertLess(time.monotonic() - start, 5)
        server.stall_reads = False
        self.assert_ok(self.command(['--lock']))
        self.assertEqual(server.selections, [None, None])

    def test_wayland_owners_forget_values_after_suspend_retention_limit(self):
        self.setup_clock()
        server = self.native_wayland()
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        self.advance_clock(181)
        end = time.monotonic() + 3
        while server.selections != [None, None] and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(server.selections, [None, None])

    def test_wayland_owners_forget_values_when_cleanup_retry_budget_is_exhausted(self):
        server = self.native_wayland()
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        server.hide_mime = True
        for _ in range(8):
            self.assert_ok(self.command(['--lock']))
        end = time.monotonic() + 3
        while server.selections != [None, None] and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(server.selections, [None, None])
        self.assertEqual(self.assert_ok(self.command(['--lock'])).strip(), 'vault locked')

    def test_clipboard_xsel_backend_with_fake_helper(self):
        helper = self.root / 'fakebin/xclip'
        script = helper.read_text().replace("'primary' in sys.argv", "'--primary' in sys.argv").replace("'-o' in sys.argv", "'--output' in sys.argv")
        helper.unlink()
        helper = self.root / 'fakebin/xsel'
        helper.write_text(script)
        helper.chmod(0o700)
        # Isolate backend discovery from installed desktop helpers.
        self.env['PATH'] = str(helper.parent)
        self.unlock()
        self.assert_ok(self.command(['--cp', 'legacy-site']))
        self.assertEqual((self.root / 'clipboard').read_text(), 'legacy-secret')
        self.assert_ok(self.command(['--lock']))
        self.assertEqual((self.root / 'clipboard').read_text(), '')

    def test_protocol_oversized_fields_and_flags_are_rejected(self):
        self.unlock()
        path = next(self.runtime.glob('logpas/*-v7.sock'))
        frames = [struct.pack('<IIIIQ', 0x4c505337, 1, timeout, flags, 0)
                  for timeout, flags in [(3601, 0), (120, 64), (0xffffffff, 0)]]
        frames += [struct.pack('<IIIIQ', 0x4c505337, 12, 120, 0, 0) + struct.pack('<I', 0xffffffff)]
        for frame in frames:
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(4)
                client.connect(str(path))
                client.sendall(frame)
                client.shutdown(socket.SHUT_WR)
                response = b''
                while True:
                    try:
                        chunk = client.recv(4096)
                    except ConnectionResetError:
                        # A rejected header can leave an unread request body.
                        if response:
                            break
                        raise
                    if not chunk:
                        break
                    response += chunk
                self.assertGreaterEqual(len(response), 8)
                self.assertEqual(struct.unpack('<II', response[:8]), (0x4c505337, 2))
                self.assertNotIn(b'legacy-secret', response)
        self.assert_ok(self.command(['--list']))

    def test_randomized_operations_match_an_independent_model(self):
        self.unlock()
        rng = random.Random(20261025)
        model = {'legacy-site': ('legacy-user', 'legacy-secret')}
        for step in range(180):
            site = 'model-' + str(rng.randrange(12))
            login, password = 'login-' + str(step), 'secret-' + str(step)
            command = rng.choice([9, 9, 10, 12])
            before = self.vault.read_bytes()
            result, _, _, message, payload = self.cached_rpc(command, site, login, password)
            success = (command == 9 and site not in model) or (command in [10, 12] and site in model)
            self.assertEqual(result, 0 if success else 2, (step, command, message))
            if success and command in [9, 10]:
                model[site] = (login, password)
            elif not success or command == 12:
                self.assertEqual(self.vault.read_bytes(), before)
            self.assert_model(model)

    def test_parallel_cached_writes_have_no_lost_updates(self):
        self.unlock()
        def write(index):
            # Four concurrent requests remain below the deliberate worker cap.
            return index, self.cached_rpc(9, 'parallel-' + str(index), 'user', 'secret-' + str(index))
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            for index, (result, _, _, message, _) in pool.map(write, range(40)):
                self.assertEqual(result, 0, (index, message))
        self.assert_model(dict({'legacy-site': ('legacy-user', 'legacy-secret')},
                               **{'parallel-' + str(i): ('user', 'secret-' + str(i)) for i in range(40)}))

    def test_concurrent_duplicate_add_has_exactly_one_winner(self):
        self.unlock()
        def write(index):
            return self.cached_rpc(9, 'single-winner', 'user', 'secret-' + str(index))[0]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(write, range(4)))
        self.assertEqual(results.count(0), 1, results)
        self.assertEqual(results.count(2), 3, results)

    def test_permissions_and_ciphertext_do_not_expose_secrets(self):
        self.unlock()
        self.assertEqual(self.finish_entry(self.terminal(['--add', 'security', 'user']), 'unique-plaintext-marker')[0], 0)
        self.assertEqual(stat.S_IMODE(self.vault_dir.stat().st_mode), 0o700)
        for path in [self.vault, self.vault_dir / 'vault.enc.bak']:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertNotIn(b'unique-plaintext-marker', path.read_bytes())
            self.assertNotIn(b'legacy-secret', path.read_bytes())
        for path in self.runtime.glob('logpas/*.sock'):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(list(self.vault_dir.glob('vault.tmp.*')))
        self.assertFalse((self.vault_dir / 'vault.bak.tmp').exists())

    def test_readonly_export_destination_returns_failure(self):
        destination = self.vault_dir / 'vault.json'
        destination.write_text('previous-export')
        destination.chmod(0o400)
        try:
            code, output = self.auth(['--dec', '--no-cache']).finish()
            self.assertNotEqual(code, 0, 'readonly export destination reported success: ' + output)
            self.assertIn('cannot open export file:', output)
            self.assertEqual(destination.read_text(), 'previous-export')
        finally:
            destination.chmod(0o600)

    def test_entry_input_4096_bytes_without_terminal_truncation(self):
        self.unlock()
        for length in [4095, 4096]:
            site = 'max-input-' + str(length)
            terminal = self.terminal(['--add', site, 'user'])
            terminal.expect('Entry password: ')
            self.assertFalse(termios.tcgetattr(terminal.slave)[3] & termios.ICANON)
            terminal.send('p' * length)
            terminal.expect('Repeat entry password: ')
            terminal.send('p' * length)
            self.assertEqual(terminal.process.wait(timeout=15), 0)
            self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
            code, output = terminal.finish()
            self.assertEqual(code, 0, output)
            self.assertEqual(self.assert_ok(self.command(['--show', site])), 'user\n' + 'p' * length + '\n')

    def test_pasting_password_and_confirmation_together_preserves_bytes(self):
        self.unlock()
        for index in range(5):
            password = ('paste-' + str(index) + '-') + 'q' * (4096 - len('paste-0-'))
            terminal = self.terminal(['--add', 'paired-paste-' + str(index), 'user'])
            terminal.expect('Entry password: ')
            terminal.send_bytes((password + '\n' + password + '\n').encode())
            code, output = terminal.finish()
            self.assertEqual(code, 0, output)
            self.assertNotIn('qqqqqq', output)
            self.assertEqual(self.assert_ok(self.command(['--show', 'paired-paste-' + str(index)])), 'user\n' + password + '\n')

    def test_pasting_master_and_entry_fields_keeps_echo_disabled(self):
        terminal = self.terminal(['--add', 'whole-form-paste', 'user', '--no-cache'])
        terminal.expect('Master password: ')
        password = 'whole-form-secret-' + 'q' * 4078
        terminal.send_bytes((base.MASTER + '\n' + password + '\n' + password + '\n').encode())
        self.assertEqual(terminal.process.wait(timeout=15), 0)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertNotIn(base.MASTER, output)
        self.assertNotIn('qqqqqq', output)
        code, output = self.auth(['--show', 'whole-form-paste']).finish()
        self.assertEqual(code, 0, output)
        self.assertIn(password, output)

    def test_oversized_entry_input_fails_and_restores_echo(self):
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'oversized-input', 'user'])
        terminal.expect('Entry password: ')
        terminal.send('p' * 4097)
        self.assertEqual(terminal.process.wait(timeout=5), 1)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        _, output = terminal.finish()
        self.assertIn('exceeds 4096', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_canonical_terminal_does_not_silently_truncate_password(self):
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'canonical-long', 'user'])
        terminal.expect('Entry password: ')
        terminal.send('p' * 4097)
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('exceeds 4096', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_password_editing_backspace_utf8_line_and_word_erase(self):
        self.unlock()
        cases = [
            (b'abx\x7fc\n', 'abc'), (b'abx\bc\n', 'abc'),
            ('пароль🔑'.encode() + b'\x7f!\n', 'пароль!'),
            ('абв'.encode() + b'\x7f\n', 'аб'),
            (b'wrong\x15right\n', 'right'),
            ('один два'.encode() + b'\x17' + 'три\n'.encode(), 'один три'),
            (b'\x7f\x15\x17ok\n', 'ok'),
        ]
        for index, (typed, expected) in enumerate(cases):
            terminal = self.terminal(['--add', 'edited-' + str(index), 'user'])
            terminal.expect('Entry password: ')
            terminal.send_bytes(typed)
            terminal.expect('Repeat entry password: ')
            terminal.send(expected)
            self.assertEqual(terminal.process.wait(timeout=15), 0)
            self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
            code, output = terminal.finish()
            self.assertEqual(code, 0, output)
            self.assertEqual(self.assert_ok(self.command(['--show', 'edited-' + str(index)])), 'user\n' + expected + '\n')

    def test_ctrl_d_cancels_password_without_changes(self):
        self.unlock()
        original = self.vault.read_bytes()
        for typed in [b'\x04', b'partial-secret\x04']:
            terminal = self.terminal(['--add', 'cancelled', 'user'])
            terminal.expect('Entry password: ')
            terminal.send_bytes(typed)
            self.assertEqual(terminal.process.wait(timeout=5), 1)
            self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
            code, output = terminal.finish()
            self.assertEqual(code, 1, output)
            self.assertIn('input cancelled', output)
            self.assertNotIn('partial-secret', output)
            self.assertEqual(self.vault.read_bytes(), original)

    def test_terminal_generated_interrupts_restore_settings(self):
        self.unlock()
        original = self.vault.read_bytes()
        for key, requested_signal in [(b'\x03', signal.SIGINT), (b'\x1c', signal.SIGQUIT)]:
            terminal = base.Terminal(['--add', 'interrupted-by-key', 'user'], self.env, controlling=True)
            self.terminals.append(terminal)
            terminal.expect('Entry password: ')
            self.assertTrue(termios.tcgetattr(terminal.slave)[3] & termios.ISIG)
            terminal.send_bytes(b'partial-secret' + key)
            self.assertEqual(terminal.process.wait(timeout=5), 128 + requested_signal)
            self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
            _, output = terminal.finish()
            self.assertNotIn('partial-secret', output)
            self.assertEqual(self.vault.read_bytes(), original)

    def test_master_password_4096_bytes_roundtrips(self):
        self.vault.unlink()
        password = 'я' * 2048  # The limit counts bytes, not Unicode characters.
        terminal = self.terminal(['--init', '--no-cache'])
        terminal.expect('New master password: ')
        terminal.send(password)
        terminal.expect('Repeat new master password: ')
        terminal.send(password)
        self.assertEqual(terminal.process.wait(timeout=15), 0)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        self.assertEqual(terminal.finish()[0], 0)
        code, output = self.auth(['--list', '--no-cache'], password).finish()
        self.assertEqual(code, 0, output)

    def test_large_paste_is_rejected_without_truncation_or_echo(self):
        self.unlock()
        original = self.vault.read_bytes()
        terminal = self.terminal(['--add', 'large-paste', 'user'])
        terminal.expect('Entry password: ')
        terminal.send('z' * 65536)
        self.assertEqual(terminal.process.wait(timeout=10), 1)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        _, output = terminal.finish()
        self.assertIn('exceeds 4096', output)
        self.assertNotIn('zzzzzz', output)
        self.assertEqual(self.vault.read_bytes(), original)

    def test_clipboard_failure_queue_is_bounded_and_can_be_drained(self):
        self.unlock()
        helper = self.root / 'fakebin/xclip'
        original = helper.read_text()
        helper.write_text(original + '\nif "-o" not in sys.argv: sys.exit(1)\n')
        for _ in range(34):
            result = self.command(['--cp', 'legacy-site'])
            self.assertEqual(result.returncode, 1)
        self.assertIn('too many unconfirmed', result.stderr)
        helper.write_text(original)
        self.assert_ok(self.command(['--lock']))
        end = time.monotonic() + 8
        while (self.root / 'clipboard').read_text() and time.monotonic() < end:
            time.sleep(0.1)
        self.assertEqual((self.root / 'clipboard').read_text(), '')

    def test_nonprivate_runtime_is_rejected(self):
        self.runtime.chmod(0o755)
        try:
            result = self.command(['--list'])
            self.assertEqual(result.returncode, 1)
            self.assertIn('private directory', result.stderr)
        finally:
            self.runtime.chmod(0o700)

    def test_symlink_storage_directory_is_rejected(self):
        moved = self.root / 'moved-vault'
        self.vault_dir.rename(moved)
        self.vault_dir.symlink_to(moved, target_is_directory=True)
        result = self.command(['--list'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('not a symlink', result.stderr)

    def test_protocol_worker_saturation_recovers(self):
        self.unlock(timeout=2)
        path = next(self.runtime.glob('logpas/*-v7.sock'))
        clients = []
        try:
            for _ in range(8):
                client = socket.socket(socket.AF_UNIX)
                client.connect(str(path))
                client.sendall(b'\x33')
                clients.append(client)
            time.sleep(0.2)
            with socket.socket(socket.AF_UNIX) as overflow:
                overflow.settimeout(4)
                overflow.connect(str(path))
                response = b''
                while True:
                    chunk = overflow.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                self.assertIn(b'busy', response)
        finally:
            for client in clients:
                client.close()
        time.sleep(2.1)
        self.assertEqual(self.auth(['--list']).finish()[0], 0)

    def test_wrong_password_does_not_replace_an_existing_session(self):
        self.unlock(timeout=60)
        self.rpc(1)
        response = self.rpc(17, ticket=self.last_auth_epoch, authenticated=True,
                            fields=[b'', b'', b'wrong', b'', b'', b''])
        self.assertEqual(response[0], 2, response)
        self.assertIn('legacy-site', self.assert_ok(self.command(['--list'])))

    def test_import_wrong_current_password_preserves_vault_and_backup(self):
        source = self.root / 'valid.json'
        source.write_text('{"entries":[]}')
        original = self.vault.read_bytes()
        terminal = self.terminal(['--enc', str(source)])
        terminal.expect('Current master password: ', timeout=90)
        terminal.send('wrong')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertNotIn('New master password:', output)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse((self.vault_dir / 'vault.enc.bak').exists())

    def test_bulk_import_can_be_reopened_after_serialization_expansion(self):
        # Find a compact input below the limit whose canonical form grows.
        maximum = 32 * 1024 * 1024
        entry = {'site': '', 'login': 'u', 'password': 'p' * 65536}
        entries = [dict(entry, site=str(i)) for i in range(511)]
        compact = json.dumps({'entries': entries}, separators=(',', ':'))
        extra = maximum - 1024 - len(compact)
        self.assertGreater(extra, 0)
        entries.append({'site': 'tail', 'login': 'u', 'password': 'p' * min(extra - 50, 65536)})
        source = self.root / 'near-limit.json'
        compact = json.dumps({'entries': entries}, separators=(',', ':'))
        self.assertLess(len(compact), maximum)
        source.write_text(compact)
        original = self.vault.read_bytes()
        terminal = self.terminal(['--enc', str(source)])
        terminal.expect('Current master password: ', timeout=90)
        terminal.send(base.MASTER)
        terminal.expect('New master password: ')
        terminal.send(base.MASTER)
        terminal.expect('Repeat new master password: ')
        terminal.send(base.MASTER)
        code, output = terminal.finish(timeout=90)
        if code == 0:
            self.assert_ok(self.command(['--list']))
        else:
            self.assertEqual(code, 1, output)
            self.assertIn('invalid vault data size', output)
            self.assertEqual(self.vault.read_bytes(), original)


def save_failure(phase):
    def test(self):
        original = self.vault.read_bytes()
        terminal = self.auth(['--add', 'must-not-commit', 'user', '--no-cache'], LOGPAS_TEST_SAVE_FAULT=phase)
        code, output = self.finish_entry(terminal)
        self.assertEqual(code, 1, (phase, output))
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse(list(self.vault_dir.glob('vault.tmp.*')))
        self.assertFalse((self.vault_dir / 'vault.bak.tmp').exists())
        self.stop_agent()
        self.assertEqual(self.auth(['--list', '--no-cache']).finish()[0], 0)
        backup = self.vault_dir / 'vault.enc.bak'
        if backup.exists():
            self.assertEqual(backup.read_bytes(), original)
    return test


for phase in ['write-temp', 'sync-temp', 'close-temp', 'link-backup', 'rename-backup', 'sync-backup', 'replace']:
    setattr(Scenarios, 'test_save_failure_' + phase.replace('-', '_'), save_failure(phase))


OPERATIONS = [
    ['--init'], ['--recover'], ['--passwd'], ['--lock'], ['--enc', 'unused.json'], ['--dec'],
    ['--add', 'site', 'user'], ['--upd', 'site', 'user'], ['--del', 'site'], ['--show', 'site'],
    ['--cp', 'site'], ['--cl', 'site'], ['-p', 'site'], ['-l', 'site'],
    ['--srch', 'site'], ['--all'], ['--list'], ['--gen', '12'], ['--ver'], ['--status'], ['--purge-backup'],
]


def conflicting_commands(first, second):
    def test(self):
        original = self.vault.read_bytes()
        result = self.command(first + second)
        self.assertEqual(result.returncode, 1, (first, second, result.stdout, result.stderr))
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse(list(self.runtime.iterdir()))
    return test


for first, second in itertools.permutations(OPERATIONS, 2):
    name = 'test_conflict_' + first[0].lstrip('-').replace('-', '_') + '_' + second[0].lstrip('-').replace('-', '_')
    setattr(Scenarios, name, conflicting_commands(first, second))


def invalid_cli(args):
    def test(self):
        original = self.vault.read_bytes()
        result = self.command(args)
        self.assertEqual(result.returncode, 1, (args, result.stdout, result.stderr))
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse(list(self.runtime.iterdir()))
        self.assertFalse((self.root / 'clipboard').exists())
    return test


INVALID_CLI = [
    ['--unknown'], ['--lis'], ['--list', 'stray'],
    ['--add'], ['--add', 'one'], ['--add', 'a', 'b', 'c'], ['--add', '', 'u'], ['--add', 's', ''],
    ['--upd', 's'], ['--show'], ['--cp'], ['--cl'], ['-p'], ['-l'], ['--del'], ['--enc'], ['--srch'],
    ['--gen', 'abc'], ['--gen', '0'], ['--gen', '-1'], ['--gen', '4097'], ['--gen', '2147483648'],
    ['--list', '--list'], ['--show', 's', '--show', 't'],
    ['--status', '--timeout', '20'], ['--status', '--no-cache'], ['--list', '--login', 'u'],
    ['--list', '--password'], ['--upd', 's', 'u', '--login', 'v'], ['--upd', 's', 'u', '--password'],
    ['--upd', 's', '--login', ''], ['--show', 's', '--plain'], ['--list', '--by-name'],
    ['-l', 's', '-l', 't'], ['-p', 's', '-p', 't'],
    ['-l', 's', '--login', 'u'], ['-p', 's', '--password'],
    ['-l', 's', '--plain'], ['-p', 's', '--plain'],
    ['-l', 's', 'stray'], ['-p', 's', 'stray'],
    ['--l', 's'], ['--p', 's'], ['-L', 's'], ['-P', 's'],
] + [['--list', '--timeout', value] for value in ['', '-1', '3601', '1.5', 'abc', '+1', ' 1', '99999999999999999999999']]
for index, args in enumerate(INVALID_CLI):
    setattr(Scenarios, 'test_invalid_cli_{:02d}'.format(index), invalid_cli(args))


def unsafe_path(target_name, kind):
    def test(self):
        target = self.vault_dir / target_name
        if target.exists() or target.is_symlink():
            target.unlink()
        marker = self.root / 'external-marker'
        marker.write_bytes(b'unchanged-marker')
        if kind == 'symlink':
            target.symlink_to(marker)
        elif kind == 'directory':
            target.mkdir()
        else:
            os.mkfifo(target)
        start = time.monotonic()
        if target_name == 'vault.lock':
            code, output = self.auth(['--list', '--no-cache']).finish()
            self.assertEqual(code, 1, output)
            self.assertIn('cannot open vault lock', output)
        else:
            result = self.command(['--list'])
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn('regular file', result.stderr)
        self.assertLess(time.monotonic() - start, 8)
        self.assertEqual(marker.read_bytes(), b'unchanged-marker')
    return test


for target in ['vault.enc', 'vault.enc.bak', 'vault.lock']:
    for kind in ['symlink', 'directory', 'fifo']:
        setattr(Scenarios, 'test_unsafe_' + target.replace('.', '_') + '_' + kind, unsafe_path(target, kind))


def damaged_vault(kind):
    def test(self):
        original = self.vault.read_bytes()
        if kind == 'empty':
            damaged = b''
        elif kind.startswith('truncate_'):
            damaged = original[:int(kind.split('_')[1])]
        elif kind == 'oversize':
            with self.vault.open('wb') as output:
                output.truncate(32 * 1024 * 1024 + 1)
            damaged = None
        else:
            damaged = bytearray(original)
            index = {'magic': 0, 'salt': 7, 'nonce': 23, 'tag': 35, 'cipher': 51}[kind]
            damaged[index] ^= 1
        if damaged is not None:
            self.vault.write_bytes(damaged)
        before = self.vault.stat()
        terminal = self.auth(['--list', '--no-cache'])
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertEqual(self.vault.stat().st_size, before.st_size)
        self.assertEqual(self.vault.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertFalse((self.vault_dir / 'vault.enc.bak').exists())
    return test


for kind in ['empty', 'truncate_6', 'truncate_7', 'truncate_23', 'truncate_35', 'truncate_50', 'truncate_51',
             'magic', 'salt', 'nonce', 'tag', 'cipher', 'oversize']:
    setattr(Scenarios, 'test_damaged_' + kind, damaged_vault(kind))


def interrupted_prompt(stage, requested_signal):
    def test(self):
        self.unlock()
        original = self.vault.read_bytes()
        if stage == 'entry':
            terminal = self.terminal(['--add', 'interrupted', 'user'])
            terminal.expect('Entry password: ')
        elif stage == 'repeat_entry':
            terminal = self.terminal(['--add', 'interrupted', 'user'])
            terminal.expect('Entry password: ')
            terminal.send('secret')
            terminal.expect('Repeat entry password: ')
        elif stage == 'new_master':
            terminal = self.terminal(['--passwd'])
            terminal.expect('New master password: ')
        else:
            terminal = self.terminal(['--del', 'legacy-site'])
            terminal.expect('Delete this record? [y/N]: ')
        self.assertEqual(bool(termios.tcgetattr(terminal.slave)[3] & termios.ECHO), stage == 'repeat_delete')
        terminal.process.send_signal(requested_signal)
        self.assertEqual(terminal.process.wait(timeout=5), 128 + requested_signal)
        self.assertEqual(termios.tcgetattr(terminal.slave), terminal.attributes)
        terminal.finish()
        self.assertEqual(self.vault.read_bytes(), original)
    return test


for stage in ['entry', 'repeat_entry', 'new_master', 'repeat_delete']:
    for requested_signal in [signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT]:
        setattr(Scenarios, 'test_interrupt_' + stage + '_' + str(requested_signal), interrupted_prompt(stage, requested_signal))


def load_tests(loader, tests, pattern):
    # Inherited baseline tests are run separately through CTest.
    return unittest.TestSuite(Scenarios(name) for name in loader.getTestCaseNames(Scenarios) if name in Scenarios.__dict__)


if __name__ == '__main__':
    unittest.main(verbosity=2)
