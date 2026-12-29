#!/usr/bin/env python3
"""Run the packaged Linux wallet in an isolated X11 display and network namespace."""
import argparse
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time


HELPER = Path(__file__).resolve().with_name('explorer-linux.py')
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('desktop_linux', HELPER)
linux = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linux)

ONLINE = 'Hacash Desktop'
OFFLINE = 'Hacash Desktop · Offline Wallet'
LOCAL_WALLET = 'Hacash Offline Wallet · '
# Synthetic credentials for an isolated vault only. They never go through WebKit or process arguments.
VAULT_PASSWORD = 'IsolationFixture-v02!'
ACCOUNT_PASSWORD = 'WalletAcceptance-v02!'
PRIVATE_KEY = '1'.zfill(64)
MNEMONIC = ' '.join(['abandon'] * 11 + ['about'])
INVALID_MNEMONIC = ' '.join(['abandon'] * 12)
WATCH_ADDRESS = '15V73LBNdoN5zLPUog2DCKTTjj1pu4CH73'


class WalletHarness(linux.Harness):
    def launch(self, mode):
        self.launch_count += 1
        runtime = self.root / f'run-{self.launch_count}'
        runtime.mkdir(mode=0o700)
        # A restarted GTK process needs an independent display. Xvfb normally
        # resets when its last client exits, which can race the next startup.
        if self.launch_count > 1:
            display_path = runtime / 'display-id'
            display = self.cleanup.enter_context(display_path.open('w'))
            xvfb = subprocess.Popen([self.binary_tool('Xvfb'), '-displayfd', str(display.fileno()),
                                     '-screen', '0', '1344x940x24', '-nolisten', 'tcp', '-noreset'],
                                    pass_fds=(display.fileno(),),
                                    stderr=self.cleanup.enter_context((runtime / 'xvfb.log').open('w')))
            self.cleanup.callback(xvfb.terminate)
            self.env['DISPLAY'] = ':' + linux.wait(lambda: display_path.read_text().strip(), 'no X display')
        env = self.env if mode == 'online' else self.env | {
            key: value + '-offline' for key, value in self.env.items() if key.startswith('XDG_')
        }
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            self.inspector = f'127.0.0.1:{listener.getsockname()[1]}'
        env = env | {'WEBKIT_INSPECTOR_HTTP_SERVER': self.inspector, 'XDG_RUNTIME_DIR': str(runtime),
                     'GDK_BACKEND': 'x11', 'LIBGL_ALWAYS_SOFTWARE': '1',
                     'GSETTINGS_BACKEND': 'memory'}
        # Each restart gets a private, working session bus. An intentionally
        # nonexistent bus can leave the GTK startup waiting with no window.
        env.pop('DBUS_SESSION_BUS_ADDRESS', None)
        flags = ['--offline'] if mode == 'offline' else []
        stderr = self.cleanup.enter_context((runtime / 'app.stderr').open('wb'))
        process = subprocess.Popen(['dbus-run-session', '--', str(self.args.binary), *flags],
                                   env=env, stdout=subprocess.DEVNULL, stderr=stderr,
                                   start_new_session=True)
        def stop_process():
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    return
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
        self.cleanup.callback(stop_process)
        try:
            view = linux.wait(lambda: next((path for url, path in self.targets().items()
                                            if url.startswith('tauri://localhost') and ('mode=offline' in url) == (mode == 'offline')), None),
                              'No wallet WebKit window', timeout=45)
        except RuntimeError as error:
            raise RuntimeError(f'{error}. App exit status: {process.poll()}, X11 windows: {list(self.windows())}') from None
        return process, view

    def click(self, view, label):
        return linux.wait(
            lambda: self.evaluate(view, '''const b=[...document.querySelectorAll('button')].find(
                b=>b.getClientRects().length&&!b.disabled&&b.textContent.trim()===''' + linux.literal(label) + ''');
                if(!b)return false;b.click();return true;'''),
            f'Wallet button unavailable: {label}', timeout=30)

    def text(self, view, value):
        return linux.wait(lambda: self.evaluate(view, 'return document.body.innerText.includes(' + linux.literal(value) + ');'),
                          f'Wallet message unavailable: {value}', timeout=30)

    def status(self, view, expected):
        return linux.wait(lambda: self.evaluate(view, 'return document.querySelector("[data-vault-status]")?.textContent.trim()===' + linux.literal(expected)),
                          f'Wallet status never became {expected}', timeout=30)

    def key(self, *args, data=None):
        binary = self.binary_tool('xdotool')
        env = self.env
        if self.args.support and Path(binary).is_relative_to(self.args.support):
            env = env | {'LD_LIBRARY_PATH': str(self.args.support / 'sysroot/usr/lib/x86_64-linux-gnu')}
        subprocess.run([binary, *args], input=data, env=env, text=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=12)

    def windows(self):
        # GTK retains hidden chooser windows. On repeated selection, a stale
        # title must never overwrite the currently mapped window of that title.
        tree = subprocess.run(['xwininfo', '-root', '-tree'], env=self.env, capture_output=True, text=True)
        if tree.returncode != 0:
            return {}
        windows = {}
        for xid, title in re.findall(r'(0x[0-9a-f]+) "([^"\n]+)"', tree.stdout):
            state = subprocess.run(['xwininfo', '-id', xid], env=self.env, capture_output=True, text=True)
            if state.returncode == 0 and 'Map State: IsViewable' in state.stdout:
                windows.setdefault(title, xid)
        return windows

    def focus(self, title):
        def focus_mapped_window():
            window = self.windows().get(title)
            if not window:
                return None
            try:
                self.key('windowraise', window, 'windowfocus', window)
            except subprocess.CalledProcessError:
                return None
            return window
        window = linux.wait(focus_mapped_window, f'Native window unavailable: {title}', timeout=40)

        # GTK may map the dialog before its initial entry has focus.
        time.sleep(0.4)
        self.key('windowfocus', window)
        return window

    def expect_closed(self, title):
        def hidden_or_closed():
            window = self.windows().get(title)
            if not window:
                return True
            state = subprocess.run(['xwininfo', '-id', window], env=self.env, capture_output=True, text=True)
            return state.returncode != 0 or 'Map State: IsViewable' not in state.stdout
        linux.wait(hidden_or_closed, f'Native window still open: {title}', timeout=30)

    def secret(self, operation, value, repeat=None, prefix=LOCAL_WALLET):
        title = prefix + operation
        self.focus(title)
        self.key('type', '--clearmodifiers', '--delay', '5', '--file', '-', data=value)
        if repeat is not None:
            self.key('key', '--clearmodifiers', 'Tab')
            self.key('type', '--clearmodifiers', '--delay', '5', '--file', '-', data=repeat)
        self.key('key', '--clearmodifiers', 'Return')
        self.expect_closed(title)

    def confirm(self, operation):
        title = LOCAL_WALLET + operation
        self.focus(title)
        self.key('key', '--clearmodifiers', '--delay', '150', 'Tab', 'Return')
        self.expect_closed(title)

    def choose_file(self, title, path):
        self.focus(title)
        self.key('key', '--clearmodifiers', '--delay', '125', 'ctrl+l', 'ctrl+a')
        self.key('type', '--clearmodifiers', '--delay', '4', '--file', '-', data=str(path))
        self.key('key', '--clearmodifiers', 'Return')
        self.expect_closed(title)

    def addresses(self, view):
        return self.evaluate(view, "return [...document.querySelectorAll('.wallet-account-list button code')].map(el=>el.textContent.trim());")

    def wait_accounts(self, view, count):
        try:
            return linux.wait(lambda: values if len(values := self.addresses(view)) == count else None,
                              f'Public account list did not reach {count}', timeout=30)
        except RuntimeError as error:
            notice = self.evaluate(view, "return document.querySelector('.wallet-offline-notice.error')?.textContent.trim();")
            raise RuntimeError(f'{error}. Wallet notice: {notice or "none"}') from None

    def reject(self, view, commands):
        result = self.evaluate(view, f'''const blocked = {{}}; for (const command of {linux.literal(commands)}) {{
            try {{ await window.__TAURI_INTERNALS__.invoke(command); blocked[command]=false; }} catch {{ blocked[command]=true; }}
          }} return blocked;''')
        assert all(result.values()), result
        return result


def run_offline(app, backup, public_list):
    process, view = app.launch('offline')
    app.language(view, 'en-US')
    app.status(view, 'No wallet yet')
    fences = app.reject(view, ['node_snapshot', 'explorer_settings', 'watch_status', 'watch_import_public'])
    app.click(view, 'Create encrypted wallet')
    app.secret('Create encrypted wallet', VAULT_PASSWORD, VAULT_PASSWORD)
    app.status(view, 'Unlocked')

    app.click(view, 'Create random account')
    app.field(view, 'Label (optional)', 'Random fixture')
    app.click(view, 'Continue in native window')
    app.text(view, 'Randomly generated')
    app.click(view, 'Confirm and save')
    app.confirm('Confirm account address')
    app.wait_accounts(view, 1)
    app.text(view, 'Export an encrypted backup of this wallet.')

    fixtures = [
        ('Password fixture', ACCOUNT_PASSWORD, 'Recognized as an account password', None),
        ('Private key fixture', PRIVATE_KEY, 'Recognized as a private key', '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH'),
        ('Mnemonic fixture', MNEMONIC, 'Recognized as an English recovery phrase', '1HtadDVwWvHrvvDY1uXSvwT4GJ6sTCAgLH'),
    ]
    app.click(view, 'Import account')
    app.click(view, 'Continue in native window')
    app.secret('Enter account material', INVALID_MNEMONIC)
    app.text(view, 'Check the words and their order.')
    for label, secret, recognized, known_address in fixtures:
        app.click(view, 'Import account')
        app.field(view, 'Label (optional)', label)
        if label == 'Password fixture':
            app.language(view, 'zh-CN')
            app.click(view, '继续到原生窗口')
            app.secret('输入账户资料', secret, prefix='Hacash 离线钱包 · ')
            app.text(view, '识别为账户密码')
            app.language(view, 'en-US')
        else:
            app.click(view, 'Continue in native window')
            app.secret('Enter account material', secret)
        app.text(view, recognized)
        if known_address:
            app.text(view, known_address)
        if label == 'Mnemonic fixture':
            app.screenshot('wallet-offline-import-public-preview', OFFLINE)
        app.click(view, 'Confirm and save')
        app.confirm('Confirm account address')
        app.text(view, label)

    app.click(view, 'Add watch address')
    app.field(view, 'Public address', WATCH_ADDRESS)
    app.field(view, 'Label (optional)', 'Watch fixture')
    app.click(view, 'Add to accounts')
    addresses = app.wait_accounts(view, 5)
    assert len(set(addresses)) == 5
    app.click(view, 'Lock wallet')
    app.status(view, 'Locked')
    assert app.addresses(view) == []
    app.click(view, 'Unlock wallet')
    app.secret('Unlock wallet', 'IncorrectFixture-v02!')
    app.text(view, 'could not be opened with this unlock password')
    app.click(view, 'Unlock wallet')
    app.secret('Unlock wallet', VAULT_PASSWORD)
    app.status(view, 'Unlocked')
    assert app.wait_accounts(view, 5) == addresses

    app.click(view, 'Encrypted backup')
    assert app.evaluate(view, "return [...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Restore backup')?.disabled;")
    app.click(view, 'Export encrypted backup')
    app.choose_file('Save encrypted wallet backup', backup)
    app.text(view, 'Encrypted backup exported.')
    app.text(view, 'An encrypted backup of this version was exported.')
    assert backup.is_file() and backup.stat().st_size > 100
    app.screenshot('wallet-offline-encrypted-backup', OFFLINE)
    saved_bytes = backup.read_bytes()
    def inspect_backup():
        app.click(view, 'Verify without restoring')
        app.choose_file('Verify backup without restoring', backup)
        app.secret('Verify wallet backup', VAULT_PASSWORD)
        app.text(view, 'Decrypted backup contains 5')
        assert backup.read_bytes() == saved_bytes
    inspect_backup()
    assert app.evaluate(view, "return !document.body.innerText.includes('Signing access or label differs');")

    app.click(view, 'Accounts')
    app.click(view, 'Edit label')
    app.field(view, 'Label (optional)', 'Renamed watch fixture')
    app.click(view, 'Save label')
    app.text(view, 'Renamed watch fixture')
    app.text(view, 'Export an encrypted backup of this wallet.')
    app.click(view, 'Encrypted backup')
    inspect_backup()
    app.text(view, 'Signing access or label differs')
    app.click(view, 'Accounts')
    app.text(view, 'Renamed watch fixture')
    assert app.wait_accounts(view, 5) == addresses

    app.click(view, 'Public address handoff')
    assert app.evaluate(view, '''const inputs=[...document.querySelectorAll('.wallet-export-list input')];
        if(inputs.length!==5)return false;inputs[0].click();inputs[1].click();return inputs[0].checked&&inputs[1].checked;''')
    app.click(view, 'Export public addresses')
    app.choose_file('Save public watch accounts', public_list)
    app.text(view, 'Public addresses exported.')
    assert public_list.is_file()
    exported_accounts = json.loads(public_list.read_text())['accounts']
    assert len(exported_accounts) == 2 and all(set(account) == {'address', 'label'} for account in exported_accounts)
    origins = app.evaluate(view, '''return [...new Set(performance.getEntriesByType('resource').map(item=>{
        const url=new URL(item.name);return url.protocol+'//'+url.hostname;
      }))];''')
    assert set(origins) <= {'tauri://localhost', 'http://tauri.localhost', 'ipc://localhost', 'http://ipc.localhost'}, origins
    app.process_close(process, OFFLINE)
    process, view = app.launch('offline')
    app.language(view, 'en-US')
    app.status(view, 'Locked')
    app.click(view, 'Unlock wallet')
    app.secret('Unlock wallet', VAULT_PASSWORD)
    app.text(view, 'Renamed watch fixture')
    app.text(view, 'Export an encrypted backup of this wallet.')
    assert app.wait_accounts(view, 5) == addresses
    app.process_close(process, OFFLINE)
    return addresses, fences


def restore(app, backup, addresses):
    original = app.env
    app.env = original | {
        'XDG_DATA_HOME': str(app.root / 'r-data'), 'XDG_CONFIG_HOME': str(app.root / 'r-config'),
        'XDG_CACHE_HOME': str(app.root / 'r-cache'), 'XDG_RUNTIME_DIR': str(app.root / 'r-run'),
    }
    try:
        process, view = app.launch('offline')
        app.language(view, 'en-US')
        app.status(view, 'No wallet yet')
        app.click(view, 'Encrypted backup')
        app.click(view, 'Restore backup')
        app.choose_file('Open wallet backup', backup)
        app.secret('Verify wallet backup', VAULT_PASSWORD)
        app.text(view, 'Review backup accounts')
        app.click(view, 'Confirm and save')
        app.confirm('Confirm account restoration')
        app.click(view, 'Accounts')
        if not app.evaluate(view, 'return document.querySelector("[data-vault-status]")?.textContent.trim()==="Unlocked"'):
            app.click(view, 'Unlock wallet')
            app.secret('Unlock wallet', VAULT_PASSWORD)
        assert app.wait_accounts(view, len(addresses)) == addresses
        app.screenshot('wallet-offline-restored-accounts', OFFLINE)
        app.language(view, 'zh-CN')
        app.status(view, '已解锁')
        app.screenshot('wallet-offline-restored-accounts-zh', OFFLINE)
        app.process_close(process, OFFLINE)
    finally:
        app.env = original


def run_online(app, public_list):
    process, view = app.launch('online')
    app.language(view, 'en-US')
    fences = app.reject(view, ['wallet_status', 'wallet_lock', 'wallet_create', 'wallet_preview_import'])
    app.evaluate(view, "location.hash='wallet';return true;")
    app.click(view, 'Import public addresses')
    app.choose_file('Open public watch accounts', public_list)
    app.confirm('Confirm watch account import')
    addresses = app.wait_accounts(view, 2)
    app.screenshot('wallet-online-public-accounts', ONLINE)
    app.click(view, 'Remove watch address')
    app.click(view, 'Confirm removal')
    remaining = app.wait_accounts(view, 1)
    assert remaining[0] in addresses
    app.process_close(process, ONLINE)
    process, view = app.launch('online')
    app.evaluate(view, "location.hash='wallet';return true;")
    assert app.wait_accounts(view, 1) == remaining
    app.process_close(process, ONLINE)
    return fences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--support', type=Path)
    parser.add_argument('--node', default='node')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    assert socket.if_nameindex() == [(1, 'lo')], 'Run in a network namespace containing only the loopback interface'
    assert not args.output.exists() or not any(args.output.iterdir()), 'Use an empty output directory'
    with contextlib.ExitStack() as cleanup:
        app = WalletHarness(args, cleanup)
        backup = app.root / 'wallet-fixture.hacbackup'
        public_list = app.root / 'addresses-fixture.hacwatch'
        addresses, offline_fences = run_offline(app, backup, public_list)
        restore(app, backup, addresses)
        online_fences = run_online(app, public_list)
        app.record(network_interfaces=['lo'], random_created=True, imported_account_types=3, restored_accounts=len(addresses),
                   backup_label_change_detected=True, wrong_password_rejected=True, invalid_mnemonic_rejected=True,
                   online_persistence=True, offline_permissions_rejected=offline_fences, online_permissions_rejected=online_fences)
        print(f'Linux wallet acceptance passed. Artifacts in {app.root}')


if __name__ == '__main__':
    main()
