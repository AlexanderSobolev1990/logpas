#!/usr/bin/env python3
"""CLI usability contracts, with synthetic vaults, a fake clock and clipboard."""
import re
import subprocess
import termios
import unittest

import scenarios as suite
from regressions import APP, MASTER, Terminal


class Usability(suite.Scenarios):
    def unlock(self, timeout=75):
        super().unlock(timeout)

    def status(self):
        return self.assert_ok(self.command(['--status']))

    def remaining(self):
        return int(re.search(r'(\d+) seconds remaining', self.status()).group(1))

    def table_entries(self):
        entries = [
            {'site': 'alpha', 'login': 'alice', 'password': 'secret-a'},
            {'site': 'почта', 'login': 'Иван', 'password': 'secret-b'},
            {'site': '账户', 'login': '用户', 'password': 'secret-c'},
            {'site': 'é', 'login': '🔐', 'password': 'secret-d'},
            {'site': '👩‍💻', 'login': '🇷🇺', 'password': 'secret-e'},
        ]
        self.import_entries(entries)
        return entries

    def test_bare_command_is_numbered_list_and_plain_is_compatible(self):
        self.unlock()
        self.assertEqual(self.assert_ok(self.command([])), self.assert_ok(self.command(['--list'])))
        table = self.assert_ok(self.command([]))
        self.assertIn('No.', table)
        self.assertIn('legacy-user', table)
        self.assertNotIn('legacy-secret', table)
        self.assertEqual(self.assert_ok(self.command(['--plain'])), 'legacy-site\n')

    def test_bare_command_accepts_session_options(self):
        code, output = self.auth(['--timeout', '300']).finish()
        self.assertEqual(code, 0, output)
        self.assertIn('legacy-site', output)
        self.assertIn('idle timeout 300 seconds', self.status())
        code, output = self.auth(['--no-cache']).finish()
        self.assertEqual(code, 0, output)
        self.assertIn('legacy-site', output)
        self.assertIn('Vault locked', self.status())

    def test_table_aligns_unicode_in_display_cells_even_in_c_locale(self):
        self.table_entries()
        output = self.assert_ok(self.command([], LC_ALL='C'))
        rows = [line for line in output.splitlines() if ' | ' in line]
        # Every row has site width five, including CJK and combining sequences.
        for row in rows:
            number, site, login = row.split(' | ')
            self.assertEqual(len(number), 3)
        expected = ['alpha', 'почта', '账户 ', 'é    ', '👩‍💻   ']
        self.assertEqual([row.split(' | ')[1] for row in rows[1:]], expected)
        self.assertEqual([row.split(' | ')[2] for row in rows[1:]],
                         ['alice', 'Иван ', '用户 ', '🔐   ', '🇷🇺   '])

    def test_narrow_table_truncates_graphemes_and_copies_full_values(self):
        login = '用户👩‍💻' * 30
        self.import_entries([{'site': 'почта' * 30, 'login': login, 'password': 'secret'}])
        terminal = Terminal([], self.env, columns=32)
        self.terminals.append(terminal)
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertIn('…', output)
        self.assertNotIn('�', output)
        self.assertNotIn('secret', output)
        self.assert_ok(self.command(['--cl', '1']))
        self.assertEqual((self.root / 'clipboard').read_text(), login)

    def test_numeric_selection_requires_a_list_in_the_invoking_context(self):
        self.import_entries([{'site': 'a', 'login': 'u', 'password': 'p'}])
        result = self.command(['--cl', '1'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('numbered list', result.stderr)
        self.assert_ok(self.command([]))
        self.assert_ok(self.command(['--cl', '1']))
        self.assertEqual((self.root / 'clipboard').read_text(), 'u')
        # A separate parent process must not inherit this shell's numbering.
        process = subprocess.run(['/bin/bash', '-c', '"$1" --cl 1; result=$?; exit "$result"', 'shell', APP],
                                 env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        self.assertEqual(process.returncode, 1, process.stdout + process.stderr)
        self.assertIn('numbered list', process.stderr)

    def test_search_preserves_full_list_numbers(self):
        self.table_entries()
        search = self.assert_ok(self.command(['--srch', '账户']))
        self.assertRegex(search, r'\n\s*3 \|')
        self.assert_ok(self.command(['--cp', '3']))
        self.assertEqual((self.root / 'clipboard').read_text(), 'secret-c')

    def test_numeric_site_names_have_an_explicit_escape(self):
        self.import_entries([{'site': '2', 'login': 'numeric-name', 'password': 'p'},
                             {'site': 'other', 'login': 'second-row', 'password': 'q'}])
        self.assert_ok(self.command([]))
        self.assertEqual(self.assert_ok(self.command(['--show', '2'])), 'second-row\nq\n')
        self.assertEqual(self.assert_ok(self.command(['--show', '2', '--by-name'])), 'numeric-name\np\n')
        self.assert_ok(self.command(['-l', '2', '--by-name']))
        self.assertEqual((self.root / 'clipboard').read_text(), 'numeric-name')
        self.assert_ok(self.command(['-p', '2', '--by-name']))
        self.assertEqual((self.root / 'clipboard').read_text(), 'p')

    def test_mutations_make_old_numbers_stale_until_relisted(self):
        self.unlock()
        self.assertEqual(self.finish_entry(self.terminal(['--add', 'new', 'new-user']))[0], 0)
        result = self.command(['--cl', '1'])
        self.assertEqual(result.returncode, 1)
        self.assertIn('list has changed', result.stderr)
        self.assert_ok(self.command([]))
        self.assert_ok(self.command(['--cl', '2']))
        self.assertEqual((self.root / 'clipboard').read_text(), 'new-user')

    def test_inflight_numeric_delete_keeps_its_original_snapshot(self):
        self.unlock()
        terminal = self.terminal(['--del', '1'])
        terminal.expect('Delete this record? [y/N]: ')
        self.assertEqual(self.finish_entry(self.terminal(['--add', 'new', 'new-user']))[0], 0)
        self.assert_ok(self.command([]))
        terminal.send('y')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('list has changed', output)
        self.assertIn('legacy-user', self.assert_ok(self.command(['--show', 'legacy-site'])))

    def test_copy_picker_validates_choice_and_cancellation(self):
        self.table_entries()
        terminal = self.terminal(['--cl'])
        terminal.expect('Record number (Enter cancels): ')
        self.assertTrue(termios.tcgetattr(terminal.slave)[3] & termios.ECHO)
        terminal.send('999')
        terminal.expect('Choose a number')
        terminal.expect('Record number (Enter cancels): ')
        terminal.send('2')
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual((self.root / 'clipboard').read_text(), 'Иван')
        terminal = self.terminal(['--cp'])
        terminal.expect('Record number (Enter cancels): ')
        terminal.send('')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertIn('selection cancelled', output)
        self.assertEqual((self.root / 'clipboard').read_text(), 'Иван')
        self.assertIn('requires a terminal', self.command(['--cp']).stderr)

    def test_short_copy_options_preserve_fields_and_support_picker(self):
        self.unlock()
        for short, long, expected in [('-l', '--cl', 'legacy-user'), ('-p', '--cp', 'legacy-secret')]:
            for option in [short, long]:
                for selector in ['legacy-site', '1']:
                    with self.subTest(option=option, selector=selector):
                        self.assert_ok(self.command([option, selector]))
                        self.assertEqual((self.root / 'clipboard').read_text(), expected)
            terminal = self.terminal([short])
            terminal.expect('Record number (Enter cancels): ')
            terminal.send('1')
            code, output = terminal.finish()
            self.assertEqual(code, 0, output)
            self.assertEqual((self.root / 'clipboard').read_text(), expected)

    def test_combined_short_options_cannot_copy_a_matching_site(self):
        sites = ['p', 'l', 'ogin', 'assword', 'asswd', 'urge-backup', 'lain', 'ist', 'ock',
                 '=legacy-site', 'legacy-site']
        self.import_entries([{'site': site, 'login': 'login:' + site, 'password': 'password:' + site}
                             for site in sites])
        for args, expected in [(['-l', 'p'], 'login:p'), (['-p', 'l'], 'password:l'),
                               (['--cl=legacy-site'], 'login:legacy-site'),
                               (['--cp=legacy-site'], 'password:legacy-site')]:
            self.assert_ok(self.command(args))
            self.assertEqual((self.root / 'clipboard').read_text(), expected)
        self.assert_ok(self.command(['--cl', 'p']))
        original = self.vault.read_bytes()
        for option in ['-lp', '-pl', '-login', '-password', '-passwd', '-purge-backup', '-plain',
                       '-list', '-lock', '-p=legacy-site', '-l=legacy-site',
                       '-plegacy-site', '-llegacy-site']:
            with self.subTest(option=option):
                result = self.command([option])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('space', result.stderr)
                self.assertEqual((self.root / 'clipboard').read_text(), 'login:p')
                self.assertEqual(self.vault.read_bytes(), original)

    def test_partial_update_and_interactive_no_change(self):
        self.unlock()
        self.assert_ok(self.command(['--upd', '1', '--login', 'updated']))
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'updated\nlegacy-secret\n')
        self.assert_ok(self.command([]))
        terminal = self.terminal(['--upd', '1', '--password'])
        self.assertEqual(self.finish_entry(terminal, 'changed')[0], 0)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'updated\nchanged\n')
        before = self.vault.read_bytes()
        terminal = self.terminal(['--upd', 'legacy-site'])
        terminal.expect('New login (Enter keeps the current login): ')
        terminal.send('')
        terminal.expect('Change entry password? [y/N]: ')
        terminal.send('n')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertIn('No changes.', output)
        self.assertEqual(self.vault.read_bytes(), before)

    def test_interactive_update_changes_login_and_keeps_password(self):
        self.unlock()
        terminal = self.terminal(['--upd', 'legacy-site'])
        terminal.expect('New login (Enter keeps the current login): ')
        terminal.send('new-login')
        terminal.expect('Change entry password? [y/N]: ')
        terminal.send('n')
        self.assertEqual(terminal.finish()[0], 0)
        self.assertEqual(self.assert_ok(self.command(['--show', 'legacy-site'])), 'new-login\nlegacy-secret\n')

    def test_no_cache_works_through_numbered_preview_and_picker(self):
        self.unlock()
        terminal = self.auth(['--upd', '1', '--password', '--no-cache'])
        code, output = self.finish_entry(terminal, 'no-cache-secret')
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count('Master password: '), 1)
        self.assertIn('Vault locked', self.status())
        terminal = self.auth(['-p', '--no-cache'])
        terminal.expect('Record number (Enter cancels): ')
        terminal.send('1')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count('Master password: '), 1)
        self.assertEqual((self.root / 'clipboard').read_text(), 'no-cache-secret')
        self.assertIn('Vault locked', self.status())

    def test_invalid_numbers_never_fall_back_to_site_names(self):
        self.unlock()
        for value in ['0', '999', '9' * 200]:
            result = self.command(['--cl', value])
            self.assertEqual(result.returncode, 1)
            self.assertIn('record number is out of range', result.stderr)
        self.assertFalse((self.root / 'clipboard').exists())

    def test_wrong_master_fails_before_any_entry_password(self):
        terminal = self.auth(['--add', 'a', 'u'], 'wrong')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertNotIn('Entry password:', output)
        self.assertIn('Vault locked', self.status())

    def test_verified_auth_survives_a_lookup_error_without_error_renewal(self):
        self.setup_clock()
        terminal = self.auth(['--show', 'missing'])
        self.assertEqual(terminal.finish()[0], 1)
        self.assertIn('idle timeout 75 seconds', self.status())
        self.advance_clock(30)
        self.assertEqual(self.command(['--show', 'missing']).returncode, 1)
        self.assertLessEqual(self.remaining(), 45)
        self.assert_ok(self.command(['--show', 'legacy-site']))
        self.assertGreaterEqual(self.remaining(), 74)

    def test_clipboard_failure_keeps_verified_authentication(self):
        (self.root / 'fakebin/xclip').write_text('#!/bin/sh\nexit 1\n')
        terminal = self.auth(['--cp', 'legacy-site'])
        self.assertEqual(terminal.finish()[0], 1)
        self.assertIn('Vault unlocked:', self.status())
        self.assert_ok(self.command(['--all']))

    def test_default_75_seconds_status_never_renews_or_starts_agent(self):
        self.setup_clock()
        self.assertIn('Vault locked', self.status())
        self.assertFalse(list(self.runtime.glob('logpas/*.sock')))
        self.assertEqual(self.auth([]).finish()[0], 0)
        self.assertIn('idle timeout 75 seconds', self.status())
        self.advance_clock(50)
        self.assertLessEqual(self.remaining(), 25)
        self.advance_clock(76)
        self.assertIn('Vault locked', self.status())

    def test_timeout_override_persists_until_lock_or_expiry(self):
        self.setup_clock()
        self.unlock(300)
        self.advance_clock(150)
        self.assert_ok(self.command([]))
        self.assertIn('idle timeout 300 seconds', self.status())
        self.assertGreaterEqual(self.remaining(), 299)
        self.assert_ok(self.command(['--lock']))
        self.assertEqual(self.auth([]).finish()[0], 0)
        self.assertIn('idle timeout 75 seconds', self.status())

    def test_bulk_export_delete_and_master_change_share_one_session(self):
        self.assertEqual(self.auth([]).finish()[0], 0)
        self.assert_ok(self.command(['--all']))
        self.assert_ok(self.command(['--dec']))
        terminal = self.terminal(['--del', 'legacy-site'])
        terminal.expect('legacy-site')
        terminal.expect('legacy-user')
        terminal.expect('Delete this record? [y/N]: ')
        terminal.send('n')
        code, output = terminal.finish()
        self.assertEqual(code, 1, output)
        self.assertNotIn('Master password', output)
        self.change_master('changed')
        self.assert_ok(self.command(['--all']))
        self.assertIn('idle timeout 75 seconds', self.status())

    def test_expiry_mid_form_keeps_entry_fields(self):
        self.setup_clock()
        self.assertEqual(self.auth([]).finish()[0], 0)
        terminal = self.terminal(['--add', 'preserved', 'u'])
        terminal.expect('Entry password: ')
        self.advance_clock(76)
        terminal.send('preserved-secret')
        terminal.expect('Repeat entry password: ')
        terminal.send('preserved-secret')
        terminal.expect('Master password (session locked or expired): ')
        terminal.send(MASTER)
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count('Entry password: '), 1)
        self.assertEqual(self.assert_ok(self.command(['--show', 'preserved'])), 'u\npreserved-secret\n')

    def test_recovery_uses_matching_cached_key_and_restores_timeout(self):
        original = self.vault.read_bytes()
        (self.vault_dir / 'vault.enc.bak').write_bytes(original)
        self.assertEqual(self.auth([]).finish()[0], 0)
        terminal = self.terminal(['--recover'])
        terminal.expect('Type RESTORE: ')
        terminal.send('RESTORE')
        code, output = terminal.finish()
        self.assertEqual(code, 0, output)
        self.assertNotIn('Backup master password:', output)
        self.assertIn('idle timeout 75 seconds', self.status())
        self.assert_ok(self.command([]))

    def test_recovery_with_old_key_requests_backup_master_only(self):
        legacy_backup = self.vault.read_bytes()
        self.assertEqual(self.auth([]).finish()[0], 0)
        self.change_master('changed-master')
        # Previously created backups remain readable with their own master.
        (self.vault_dir / 'vault.enc.bak').write_bytes(legacy_backup)
        terminal = self.terminal(['--recover'])
        terminal.expect('Backup master password: ')
        terminal.send(MASTER)
        terminal.expect('Type RESTORE: ')
        terminal.send('RESTORE')
        self.assertEqual(terminal.finish()[0], 0)
        self.assert_ok(self.command([]))
        self.assertIn('idle timeout 75 seconds', self.status())


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(Usability(name) for name in loader.getTestCaseNames(Usability) if name in Usability.__dict__)


if __name__ == '__main__':
    unittest.main(verbosity=2)
