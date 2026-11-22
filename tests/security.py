#!/usr/bin/env python3
"""Adversarial security and numbering contracts; synthetic vaults only."""
import json
import random
import re
import socket
import struct
import subprocess
import unittest

from usability import Usability
from regressions import APP, MASTER


class Security(Usability):
    def assert_table(self, model):
        output = self.assert_ok(self.command([]))
        rows = []
        for line in output.splitlines():
            match = re.fullmatch(r'\s*(\d+) \| (.*?) *\| (.*?) *', line)
            if match:
                rows.append((int(match[1]), match[2].rstrip(), match[3].rstrip()))
        self.assertEqual(rows, [(i + 1, e['site'], e['login']) for i, e in enumerate(model)])

    def mutate(self, command, site, login='', password=''):
        response = self.cached_rpc(command, site, login, password)
        self.assertEqual(response[0], 0, response)

    def test_numbering_compacts_first_middle_last_and_empty(self):
        model = [{'site': 'site-' + str(i), 'login': 'login-' + str(i), 'password': 'secret-' + str(i)}
                 for i in range(12)]
        self.import_entries(model)
        self.assert_table(model)
        for index in [0, 5, -1]:
            number = (index if index >= 0 else len(model) + index) + 1
            terminal = self.terminal(['--del', str(number)])
            terminal.expect('Site: ' + model[index]['site'])
            terminal.expect('Delete this record? [y/N]: ')
            terminal.send('y')
            self.assertEqual(terminal.finish()[0], 0)
            model.pop(index)
            stale = self.command(['--cl', '1'])
            self.assertEqual(stale.returncode, 1, stale.stdout + stale.stderr)
            self.assertIn('list has changed', stale.stderr)
            self.assert_table(model)
            self.assertEqual(self.assert_ok(self.command(['--show', '1'])),
                             model[0]['login'] + '\n' + model[0]['password'] + '\n')
        self.assertEqual(self.finish_entry(self.terminal(['--add', 'appended', 'last-user']), 'last-secret')[0], 0)
        model.append({'site': 'appended', 'login': 'last-user', 'password': 'last-secret'})
        self.assert_table(model)
        self.assert_ok(self.command(['--cp', str(len(model))]))
        self.assertEqual((self.root / 'clipboard').read_text(), 'last-secret')
        for entry in list(model):
            self.mutate(11, entry['site'])
            model.pop(0)
            self.assert_table(model)
        self.mutate(9, 'reborn', 'new-user', 'new-secret')
        self.assert_table([{'site': 'reborn', 'login': 'new-user', 'password': 'new-secret'}])
        self.assertEqual(self.assert_ok(self.command(['--show', '1'])), 'new-user\nnew-secret\n')

    def test_randomized_numbering_matches_an_independent_model(self):
        model = [{'site': 'seed', 'login': 'user-seed', 'password': 'password-seed'}]
        self.import_entries(model)
        self.assert_table(model)
        randomizer = random.Random(20261122)
        for step in range(60):
            if len(model) < 2 or randomizer.randrange(3) == 0:
                entry = {'site': 'site-' + str(step), 'login': 'user-' + str(step), 'password': 'password-' + str(step)}
                self.mutate(9, entry['site'], entry['login'], entry['password'])
                model.append(entry)
            else:
                index = randomizer.randrange(len(model))
                if randomizer.randrange(2):
                    entry = dict(model[index], login='changed-' + str(step), password='updated-' + str(step))
                    self.mutate(10, entry['site'], entry['login'], entry['password'])
                    model[index] = entry
                else:
                    self.mutate(11, model.pop(index)['site'])
            self.assertEqual(self.command(['--show', '1']).returncode, 1)
            self.assert_table(model)
            number = randomizer.randrange(len(model)) + 1
            self.assertEqual(self.assert_ok(self.command(['--show', str(number)])),
                             model[number - 1]['login'] + '\n' + model[number - 1]['password'] + '\n')

    def test_numbering_10000_boundary_and_search_after_deletion(self):
        model = [{'site': 's-' + str(i), 'login': 'u-' + str(i), 'password': 'p-' + str(i)}
                 for i in range(10000)]
        self.import_entries(model)
        self.assert_table(model)
        self.assertEqual(self.assert_ok(self.command(['--show', '10000'])), 'u-9999\np-9999\n')
        self.mutate(11, 's-0')
        self.assertEqual(self.command(['--show', '10000']).returncode, 1)
        search = self.assert_ok(self.command(['--srch', 's-9999']))
        self.assertRegex(search, r'\n\s*9999 \| s-9999')
        self.assertEqual(self.assert_ok(self.command(['--show', '9999'])), 'u-9999\np-9999\n')
        self.assertEqual(self.command(['--show', '10000']).returncode, 1)

    def test_failed_list_output_cannot_publish_different_numbering(self):
        model = [{'site': site, 'login': site + '-user', 'password': site + '-secret'}
                 for site in ['first', 'second', 'third']]
        self.import_entries(model)
        self.assert_table(model)
        self.mutate(11, 'first')
        with open('/dev/full', 'w') as output:
            failed = subprocess.run([APP, '--list'], env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.PIPE, text=True, timeout=15)
        self.assertEqual(failed.returncode, 1, failed.stderr)
        self.assertIn('cannot write stdout', failed.stderr)
        # The only successfully displayed numbering still said first=1.
        stale = self.command(['--show', '1'])
        self.assertEqual(stale.returncode, 1, stale.stdout + stale.stderr)
        self.assertIn('list has changed', stale.stderr)
        self.assert_table(model[1:])
        self.assertEqual(self.assert_ok(self.command(['--show', '1'])), 'second-user\nsecond-secret\n')

    def test_pending_list_cannot_replace_a_newer_list(self):
        self.unlock()
        ticket = self.rpc(1)[2]
        initial = self.rpc(16, ticket=ticket, table=True, scope='publication-race')
        self.assertEqual(initial[0], 0, initial)
        old = initial.selection
        self.mutate(9, 'new-record', 'new-user', 'new-secret')
        newer = self.rpc(16, ticket=ticket, table=True, scope='publication-race')
        self.assertEqual(newer[0], 0, newer)
        self.assertNotEqual(old, newer.selection)
        ack = self.rpc(22, scope='publication-race', selection=newer.selection)
        self.assertEqual(ack[0], 0, ack)
        stale_ack = self.rpc(22, scope='publication-race', selection=old)
        self.assertEqual(stale_ack[0], 2, stale_ack)
        state = self.rpc(1, scope='publication-race')
        self.assertEqual(state.selection, newer.selection)
        result = self.rpc(12, ticket=state[2], fields=[b'2', b'', b'', b'', b'', b''],
                          by_number=True, scope='publication-race', selection=state.selection)
        self.assertEqual(result[0], 0, result)
        self.assertEqual(result[4], b'new-user\nnew-secret\n')

    def test_unpublished_and_expired_lists_are_not_usable_by_number(self):
        self.setup_clock()
        self.unlock(300)
        ticket = self.rpc(1)[2]
        staged = self.rpc(16, ticket=ticket, table=True, scope='unpublished', inherit=True)
        result = self.rpc(12, ticket=ticket, fields=[b'1', b'', b'', b'', b'', b''],
                          by_number=True, scope='unpublished', selection=staged.selection)
        self.assertEqual(result[0], 2, result)
        self.advance_clock(121)
        self.assertIn('Vault unlocked:', self.status())
        response = self.rpc(22, scope='unpublished', selection=staged.selection)
        self.assertEqual(response[0], 2, response)

    def test_unconditional_and_forged_mutations_are_rejected_by_agent(self):
        self.unlock()
        ticket = self.rpc(1)[2]
        original = self.vault.read_bytes()
        fields = [b'legacy-site', b'changed-user', b'', b'', b'changed-secret', b'']
        for command in [10, 11]:
            for revision in [bytes(32), b'X' * 32]:
                response = self.rpc(command, ticket=ticket, fields=fields, revision=revision)
                self.assertEqual(response[0], 2, response)
                self.assertIn(b'entry changed', response[3])
                self.assertEqual(self.vault.read_bytes(), original)
        preview = self.rpc(21, ticket=ticket, fields=[b'legacy-site', b'', b'', b'', b'', b''])
        self.assertEqual(preview[0], 0, preview)
        self.assertNotIn(b'legacy-secret', preview[4])
        self.assertNotEqual(preview.entry_revision, bytes(32))
        accepted = self.rpc(10, ticket=ticket, fields=fields, revision=preview.entry_revision)
        self.assertEqual(accepted[0], 0, accepted)
        replay = self.rpc(11, ticket=ticket, fields=fields, revision=preview.entry_revision)
        self.assertEqual(replay[0], 2, replay)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'changed-user\nchanged-secret\n')

    def test_revision_is_bound_to_record_and_vault_key(self):
        self.unlock()
        self.mutate(9, 'other', 'legacy-user', 'legacy-secret')
        ticket = self.rpc(1)[2]
        first = self.rpc(21, ticket=ticket, fields=[b'legacy-site', b'', b'', b'', b'', b''])
        other = self.rpc(21, ticket=ticket, fields=[b'other', b'', b'', b'', b'', b''])
        self.assertNotEqual(first.entry_revision, other.entry_revision)
        self.change_master('changed-master')
        ticket = self.rpc(1)[2]
        after = self.rpc(21, ticket=ticket, fields=[b'legacy-site', b'', b'', b'', b'', b''])
        self.assertNotEqual(first.entry_revision, after.entry_revision)
        self.assert_ok(self.command(['--lock']))
        denied = self.rpc(21, ticket=ticket, fields=[b'legacy-site', b'', b'', b'', b'', b''])
        self.assertEqual(denied[0], 1, denied)
        self.assertEqual(denied.entry_revision, bytes(32))
        self.assertEqual(denied[4], b'')

    def test_json_serialization_matches_an_independent_parser(self):
        randomizer = random.Random(20261123)
        alphabet = 'abc"\\' + ''.join(chr(i) for i in range(128)) + 'почта账户🔐é\u061c\u202e\u2069'
        entries = [{'site': 's-' + str(i), 'login': 'user-' + str(i),
                    'password': ''.join(randomizer.choice(alphabet) for _ in range(200))}
                   for i in range(100)]
        self.import_entries(entries)
        output = self.assert_ok(self.command(['--all']))
        self.assertEqual(json.loads(output), {'entries': entries})
        for code in ['\u061c', '\u202e', '\u2069', '\x1b', '\0']:
            self.assertNotIn(code, output)

    def test_structured_protocol_fuzz_cannot_unlock_or_change_the_vault(self):
        self.unlock()
        self.assert_ok(self.command(['--lock']))
        original = self.vault.read_bytes()
        path = next(self.runtime.glob('logpas/*-v7.sock'))
        randomizer = random.Random(20261124)
        sizes = [0, 1, 31, 128, 4096, 4097, 65536, 32 * 1024 * 1024 + 1, 0xffffffff]
        for iteration in range(200):
            command = randomizer.randrange(1, 24)
            timeout = randomizer.choice([0, 75, 3600, 3601, 0xffffffff])
            flags = randomizer.choice([0, 1, 2, 4, 8, 16, 32, 63, 64, 0xffffffff])
            frame = struct.pack('<IIIIQ', 0x4c505337, command, timeout, flags, randomizer.getrandbits(64))
            for field in range(7):
                value = bytes(randomizer.randrange(256) for _ in range(randomizer.randrange(65)))
                declared = len(value) if randomizer.randrange(2) else randomizer.choice(sizes)
                frame += struct.pack('<I', declared) + value
            frame += struct.pack('<IQ', randomizer.choice([0, 19, 20, 100, 240, 241]), randomizer.getrandbits(64))
            frame += bytes(randomizer.randrange(256) for _ in range(32))
            if randomizer.randrange(3) == 0:
                frame = frame[:randomizer.randrange(len(frame))]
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
                        self.assertTrue(response)
                        break
                    if not chunk:
                        break
                    response += chunk
                self.assertGreaterEqual(len(response), 8, iteration)
                self.assertEqual(struct.unpack('<I', response[:4])[0], 0x4c505337)
                self.assertNotIn(b'legacy-secret', response)
                self.assertNotIn(b'legacy-user', response)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse((self.vault_dir / 'vault.enc.bak').exists())
        self.assertIn('Vault locked', self.status())

    def test_named_delete_refuses_a_changed_record_after_confirmation(self):
        self.unlock()
        terminal = self.terminal(['--del', 'legacy-site'])
        terminal.expect('Delete this record? [y/N]: ')
        self.mutate(10, 'legacy-site', 'concurrent-user', 'concurrent-secret')
        terminal.send('y')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('entry changed', output)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'concurrent-user\nconcurrent-secret\n')

    def test_named_update_refuses_to_overwrite_a_concurrent_update(self):
        self.unlock()
        terminal = self.terminal(['--upd', 'legacy-site', 'pending-user'])
        terminal.expect('Entry password: ')
        self.mutate(10, 'legacy-site', 'concurrent-user', 'concurrent-secret')
        terminal.send('pending-secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('pending-secret')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('entry changed', output)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'concurrent-user\nconcurrent-secret\n')

    def test_recreated_name_cannot_reuse_an_old_delete_confirmation(self):
        self.unlock()
        terminal = self.terminal(['--del', 'legacy-site'])
        terminal.expect('Delete this record? [y/N]: ')
        self.mutate(11, 'legacy-site')
        self.mutate(9, 'legacy-site', 'replacement-user', 'replacement-secret')
        terminal.send('y')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('entry changed', output)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'replacement-user\nreplacement-secret\n')

    def test_unrelated_changes_do_not_invalidate_a_named_edit(self):
        self.unlock()
        self.mutate(9, 'other', 'other-user', 'other-secret')
        terminal = self.terminal(['--upd', 'legacy-site', 'pending-user'])
        terminal.expect('Entry password: ')
        self.mutate(10, 'other', 'other-new', 'other-updated')
        terminal.send('pending-secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('pending-secret')
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'pending-user\npending-secret\n')
        self.assertEqual(self.assert_ok(self.command(['--show', 'other'])), 'other-new\nother-updated\n')

    def test_unicode_direction_controls_are_escaped_in_all_displays(self):
        controls = '\u061c\u200e\u200f\u2028\u2029\u202e\u2066\u2069'
        site = 'visible-' + controls
        self.import_entries([{'site': site, 'login': 'user-' + controls, 'password': 'secret-' + controls}])
        for args in [[], ['--show', site], ['--all']]:
            with self.subTest(args=args):
                output = self.assert_ok(self.command(args))
                for code in controls:
                    self.assertNotIn(code, output)
                    if args:  # The table may shorten long fields to fit the terminal.
                        self.assertIn('\\u{:04x}'.format(ord(code)), output)
        terminal = self.terminal(['--del', site])
        terminal.expect('Delete this record? [y/N]: ')
        terminal.send('n')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertNotIn('\u202e', output)
        terminal = self.terminal(['--plain'])
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        for control in controls:
            self.assertNotIn(control, output)
        # Machine output and actual credential bytes retain the original data.
        self.assertEqual(self.assert_ok(self.command(['--plain'])), site + '\n')
        self.assert_ok(self.command(['--cp', site]))
        self.assertEqual((self.root / 'clipboard').read_text(), 'secret-' + controls)
        self.assertEqual(json.loads(self.assert_ok(self.command(['--all'])))['entries'][0]['site'], site)

    def test_memlock_failure_prevents_import_and_preserves_files(self):
        source = self.root / 'memory-limit.json'
        source.write_text('{"entries":[{"site":"new","login":"user","password":"memory-limit-secret"}]}')
        original = self.vault.read_bytes()
        result = self.command(['--enc', str(source)], LOGPAS_TEST_MLOCK_ERROR='1')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('memlock', result.stderr)
        self.assertNotIn('memory-limit-secret', result.stdout + result.stderr)
        self.assertEqual(self.vault.read_bytes(), original)
        self.assertFalse((self.vault_dir / 'vault.enc.bak').exists())
        self.assertFalse(list(self.vault_dir.glob('vault.*.tmp.*')))

    def test_rekey_and_backup_purge_remove_abandoned_encrypted_stages(self):
        original = self.vault.read_bytes()
        names = ['vault.tmp.A1b2C3', 'vault.rekey.tmp.D4e5F6', 'vault.bak.tmp']
        for name in names: (self.vault_dir / name).write_bytes(original)
        manual = self.vault_dir / 'vault.tmp.manual-archive'
        manual.write_bytes(original)
        exported = self.vault_dir / 'vault.json'
        exported.write_text('editable-export')
        self.change_master('new-master')
        for name in names: self.assertFalse((self.vault_dir / name).exists())
        for name in names: (self.vault_dir / name).write_bytes(original)
        terminal = self.terminal(['--purge-backup'])
        terminal.expect('Type DELETE BACKUP')
        terminal.send('DELETE BACKUP')
        self.assertEqual(terminal.finish()[0], 0)
        for name in names: self.assertFalse((self.vault_dir / name).exists())
        self.assertEqual(exported.read_text(), 'editable-export')
        self.assertEqual(manual.read_bytes(), original)

    def test_backup_purge_requires_authorization_and_explicit_confirmation(self):
        original = self.vault.read_bytes()
        backup = self.vault_dir / 'vault.enc.bak'
        backup.write_bytes(original)
        terminal = self.auth(['--purge-backup', '--no-cache'], 'wrong-master')
        self.assertEqual(terminal.finish()[0], 1)
        self.assertEqual(backup.read_bytes(), original)
        self.unlock()
        state = self.rpc(1)
        denied = self.rpc(23, ticket=state[2])
        self.assertEqual(denied[0], 2, denied)
        terminal = self.terminal(['--purge-backup'])
        terminal.expect('Type DELETE BACKUP')
        terminal.send('no')
        self.assertEqual(terminal.finish()[0], 1)
        self.assertEqual(backup.read_bytes(), original)
        terminal = self.terminal(['--purge-backup'])
        terminal.expect('Type DELETE BACKUP')
        terminal.send('DELETE BACKUP')
        self.assertEqual(terminal.finish()[0], 0)
        self.assertFalse(backup.exists())
        self.assertEqual(self.vault.read_bytes(), original)
        self.assert_ok(self.command(['--show', '1']))
        self.assertEqual(self.command(['--purge-backup']).returncode, 1)

    def test_backup_purge_rejects_changed_copy_and_pre_lock_ticket(self):
        backup = self.vault_dir / 'vault.enc.bak'
        original = self.vault.read_bytes()
        backup.write_bytes(original)
        self.unlock()
        terminal = self.terminal(['--purge-backup'])
        terminal.expect('Type DELETE BACKUP')
        backup.write_bytes(original)
        terminal.send('DELETE BACKUP')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('backup changed', output)
        state = self.rpc(1)
        self.assert_ok(self.command(['--lock']))
        denied = self.rpc(23, ticket=state[2], revision=state.entry_revision)
        self.assertEqual(denied[0], 1, denied)
        self.assertEqual(backup.read_bytes(), original)
        self.vault.unlink()
        rejected = self.command(['--purge-backup'])
        self.assertEqual(rejected.returncode, 1)
        self.assertIn('--recover', rejected.stderr)
        self.assertEqual(backup.read_bytes(), original)

    def test_rekey_stage_failures_preserve_primary_and_leave_recoverable_backup(self):
        original = self.vault.read_bytes()
        backup = self.vault_dir / 'vault.enc.bak'
        phases = ['write-temp', 'sync-temp', 'close-temp', 'write-rekey-temp',
                  'sync-rekey-temp', 'close-rekey-temp', 'replace-rekey-backup', 'sync-backup', 'replace']
        for phase in phases:
            with self.subTest(phase=phase):
                self.stop_agent()
                self.vault.write_bytes(original)
                if backup.exists(): backup.unlink()
                terminal = self.auth(['--passwd', '--no-cache'], LOGPAS_TEST_SAVE_FAULT=phase)
                terminal.expect('New master password: ')
                terminal.send('new-master')
                terminal.expect('Repeat new master password: ')
                terminal.send('new-master')
                code, output = terminal.finish()
                self.assertEqual(code, 1, output)
                self.assertEqual(self.vault.read_bytes(), original)
                self.assertFalse(list(self.vault_dir.glob('vault.tmp.*')))
                self.assertFalse(list(self.vault_dir.glob('vault.rekey.tmp.*')))
                self.stop_agent()
                self.assertEqual(self.auth(['--list', '--no-cache']).finish()[0], 0)
                if phase in ['sync-backup', 'replace']:
                    terminal = self.terminal(['--recover'])
                    terminal.expect('Backup master password: ')
                    terminal.send('new-master')
                    terminal.expect('Type RESTORE: ')
                    terminal.send('RESTORE')
                    self.assertEqual(terminal.finish()[0], 0)
                    self.assertEqual(self.auth(['--show', 'legacy-site', '--no-cache'], 'new-master').finish()[0], 0)
                else:
                    self.assertFalse(backup.exists())

    def test_crash_during_rekey_preserves_a_readable_primary_and_new_master_backup(self):
        original = self.vault.read_bytes()
        backup = self.vault_dir / 'vault.enc.bak'
        for phase in ['after-rekey-backup', 'before-replace', 'after-replace']:
            with self.subTest(phase=phase):
                self.stop_agent()
                self.vault.write_bytes(original)
                if backup.exists(): backup.unlink()
                terminal = self.auth(['--passwd', '--no-cache'], LOGPAS_TEST_CRASH_AT=phase)
                terminal.expect('New master password: ')
                terminal.send('new-master')
                terminal.expect('Repeat new master password: ')
                terminal.send('new-master')
                code, output = terminal.finish()
                self.assertEqual(code, 1, output)
                self.assertIn('outcome is unknown', output)
                self.stop_agent()
                master = 'new-master' if phase == 'after-replace' else MASTER
                self.assertEqual(self.auth(['--list', '--no-cache'], master).finish()[0], 0)
                saved_primary = self.vault.read_bytes()
                self.vault.write_bytes(backup.read_bytes())
                self.assertEqual(self.auth(['--list', '--no-cache'], 'new-master').finish()[0], 0)
                self.assertEqual(self.auth(['--list', '--no-cache'], MASTER).finish()[0], 1)
                self.vault.write_bytes(saved_primary)
                for pattern in ['vault.tmp.*', 'vault.rekey.tmp.*']:
                    for path in self.vault_dir.glob(pattern): path.unlink()

    def test_authenticated_import_rekeys_previous_contents_for_recovery(self):
        self.import_entries([{'site': 'replacement', 'login': 'new-user', 'password': 'new-secret'}], master='import-master')
        self.assertEqual(self.assert_ok(self.command(['--show', 'replacement'])), 'new-user\nnew-secret\n')
        terminal = self.terminal(['--recover'])
        terminal.expect('Type RESTORE: ')
        terminal.send('RESTORE')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertNotIn('Backup master password:', output)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'legacy-user\nlegacy-secret\n')

    def test_rekey_final_sync_failure_reports_uncertainty_and_both_files_use_new_master(self):
        terminal = self.auth(['--passwd', '--no-cache'], LOGPAS_TEST_SYNC_ERROR='1')
        terminal.expect('New master password: ')
        terminal.send('new-master')
        terminal.expect('Repeat new master password: ')
        terminal.send('new-master')
        self.assertEqual(terminal.finish()[0], 3)
        self.stop_agent()
        self.assertEqual(self.auth(['--list', '--no-cache'], 'new-master').finish()[0], 0)
        self.vault.write_bytes((self.vault_dir / 'vault.enc.bak').read_bytes())
        self.assertEqual(self.auth(['--list', '--no-cache'], 'new-master').finish()[0], 0)
        self.assertEqual(self.auth(['--list', '--no-cache'], MASTER).finish()[0], 1)


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(Security(name) for name in loader.getTestCaseNames(Security) if name in Security.__dict__)


if __name__ == '__main__':
    unittest.main(verbosity=2)
