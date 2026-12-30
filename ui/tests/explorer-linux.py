#!/usr/bin/env python3
"""Exercise the packaged Tauri UI in real WebKitGTK against loopback mainnet readers."""
import argparse
import contextlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import time
from urllib.parse import urlsplit
import urllib.request

HELPERS = Path(__file__).resolve().parent


def wait(test, description, timeout=20):
    until = time.monotonic() + timeout
    last = None
    while time.monotonic() < until:
        try:
            value = test()
            if value:
                return value
        except (RuntimeError, OSError) as error:
            last = error
        time.sleep(0.20)
    raise RuntimeError(f'{description}: {last}')


def literal(value):
    return json.dumps(value, ensure_ascii=False)


def loopback_url(value):
    parsed = urlsplit(value)
    return (parsed.scheme == 'http' and parsed.hostname == '127.0.0.1' and parsed.port is not None
            and parsed.username is None and parsed.password is None and parsed.path in ('', '/')
            and not parsed.query and not parsed.fragment)


def backup(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise RuntimeError(f'Will not replace existing test file {destination}')
    with contextlib.closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as old:
        with contextlib.closing(sqlite3.connect(destination)) as new:
            old.backup(new)


def read_checkpoint(path):
    with contextlib.closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        first, height, block_hash = db.execute('SELECT first_height, height, lower(hex(hash)) FROM index_checkpoint WHERE id=1').fetchone()
        return {'first_height': first, 'height': height, 'hash': block_hash}


class Harness:
    def __init__(self, args, cleanup):
        self.args, self.cleanup = args, cleanup
        self.root = args.output.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
        self.launch_count = 0
        self.report = {}
        display = cleanup.enter_context((self.root / 'display-id').open('w'))
        xvfb = subprocess.Popen([self.binary_tool('Xvfb'), '-displayfd', str(display.fileno()),
                                 '-screen', '0', '1344x940x24', '-nolisten', 'tcp'], pass_fds=(display.fileno(),),
                                stderr=cleanup.enter_context((self.root / 'xvfb.log').open('w')))
        cleanup.callback(xvfb.terminate)
        self.env = os.environ | {
            'PATH': '/usr/bin:/bin', 'DISPLAY': ':' + wait(lambda: (self.root / 'display-id').read_text().strip(), 'no X display'),
            'WEBKIT_DISABLE_DMABUF_RENDERER': '1', 'GTK_USE_PORTAL': '0',
            'XDG_DATA_HOME': str(self.root / 'app-data'), 'XDG_CONFIG_HOME': str(self.root / 'app-config'),
            'XDG_CACHE_HOME': str(self.root / 'app-cache'), 'XDG_RUNTIME_DIR': str(self.root / 'app-runtime'),
        }

    def binary_tool(self, tool):
        installed = shutil.which(tool)
        if installed:
            return installed
        if self.args.support:
            extracted = self.args.support / 'sysroot/usr/bin' / tool
            if extracted.is_file():
                return str(extracted)
        raise RuntimeError(f'Install {tool} or point --support at its extracted sysroot')

    def launch(self, mode):
        env = self.env if mode == 'online' else self.env | {k: v + '-offline' for k,v in self.env.items() if k.startswith('XDG_')}
        Path(env['XDG_RUNTIME_DIR']).mkdir(mode=0o700, exist_ok=True)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            self.inspector = '127.0.0.1:' + str(listener.getsockname()[1])
        env = env | {'WEBKIT_INSPECTOR_HTTP_SERVER': self.inspector}
        runtime = [] if mode == 'online' else ['--offline']
        self.launch_count += 1
        process = subprocess.Popen([str(self.args.binary), *runtime], env=env,
                                   stdout=self.cleanup.enter_context((self.root / f'{mode}-{self.launch_count}.log').open('w')),
                                   stderr=subprocess.STDOUT)
        self.cleanup.callback(lambda: process.terminate() if process.poll() is None else None)
        view = wait(lambda: next((path for url, path in self.targets().items()
                                  if url.startswith('tauri://localhost') and (mode == 'offline') == ('?mode=offline' in url)), None),
                    'no WebKit window')
        return process, view

    def record(self, **data):
        self.report.update(data)
        (self.root / 'report.json').write_text(json.dumps(self.report, ensure_ascii=False, indent=2) + '\n')

    def targets(self):
        try:
            text = self.open('http://' + self.inspector, timeout=.5).read().decode()
        except OSError:
            return {}
        return {html.unescape(url): path for url, path in re.findall(r'targeturl">(.*?)</div>.*?(/socket/[^\x27 ]+)', text)}

    def evaluate(self, view, expression):
        code = '(async()=>{' + expression + '})()'
        result = subprocess.run([self.args.node, str(HELPERS / 'webkit-inspector.mjs'), 'ws://' + self.inspector + view, code],
                                check=True, capture_output=True, text=True, timeout=48)
        obj = json.loads(result.stdout)
        if obj.get('wasThrown') or obj.get('exceptionDetails'):
            raise RuntimeError(obj)
        return obj['result'].get('value')

    def click(self, view, label):
        def click_button():
            return self.evaluate(view, 'const b=[...document.querySelectorAll("button")].find(b=>!b.disabled&&b.textContent.trim()==' + literal(label) + ');if(!b)return false;b.click();return true;')
        return wait(click_button, 'button unavailable: ' + label)

    def select(self, view, mode):
        return wait(lambda: self.evaluate(view, f'''const r=document.querySelector('input[name="index-mode"][value="{mode}"]');
            if(!r||r.disabled)return false;r.click();return r.checked;'''), 'mode unavailable: ' + mode)

    def field(self, view, label, value):
        return self.evaluate(view, 'const label=[...document.querySelectorAll("label.field")].find(el=>el.textContent.includes(' + literal(label) + ')); const input=label.querySelector("input"); input.value=' + literal(value) + ';input.dispatchEvent(new Event("input",{bubbles:true}));return input.value;')

    def status(self, view):
        return self.evaluate(view, 'return await window.__TAURI_INTERNALS__.invoke("explorer_status");')

    def status_text(self, view, text):
        return wait(lambda: self.evaluate(view, 'return document.querySelector(".explorer-runtime .chip")?.textContent.includes(' + literal(text) + ');'),
                    'WebKit status chip did not show ' + text)

    def language(self, view, code):
        wait(lambda: self.evaluate(view, f'''const trigger=document.querySelector('.topbar .language-trigger');
            if (!trigger || trigger.getAttribute('aria-disabled') === 'true') return false;
            if (document.documentElement.lang === {literal(code)}) return true;
            const button=document.querySelector('.topbar .language-menu button[lang="{code}"]');
            if (!button) {{ trigger.click(); return false; }}
            button.click(); return true;'''), 'language control unavailable')
        return wait(lambda: self.evaluate(view, 'return !document.querySelector(".language-menu") && document.documentElement.lang === ' + literal(code) + ';'), 'language did not change')

    def until_status(self, view, predicate, description, timeout=20):
        def ready():
            status = self.status(view)
            return status if predicate(status) else None
        return wait(ready, description, timeout)

    def screenshot(self, name, window='Hacash Desktop'):
        xid = self.window_id(window)
        geometry = subprocess.check_output(['xwininfo', '-id', xid], env=self.env, text=True)
        x, y, width, height = (re.search(field + r':\s*(-?\d+)', geometry)[1]
                               for field in ('Absolute upper-left X', 'Absolute upper-left Y', 'Width', 'Height'))
        command = '''import gi,sys
gi.require_version('Gdk','3.0')
from gi.repository import Gdk
Gdk.pixbuf_get_from_window(Gdk.get_default_root_window(),*map(int,sys.argv[1:5])).savev(sys.argv[5],'png',[],[])'''
        subprocess.run(['/usr/bin/python3', '-c', command, x, y, width, height, str(self.root / (name + '.png'))], env=self.env, check=True)

    def narrow_screenshot(self, view):
        xid = self.window_id('Hacash Desktop')
        exe = self.binary_tool('xdotool')
        env = self.env
        if self.args.support and Path(exe).is_relative_to(self.args.support):
            env = env | {'LD_LIBRARY_PATH': str(self.args.support / 'sysroot/usr/lib/x86_64-linux-gnu')}
        subprocess.run([exe, 'windowsize', xid, '750', '860', 'windowmove', xid, '0', '0'], env=env, check=True)
        size = wait(lambda: self.evaluate(view, 'return innerWidth <= 760 ? [innerWidth, innerHeight, document.documentElement.scrollWidth] : null;'),
                    'narrow window size unavailable')
        assert size[2] <= size[0], size
        self.screenshot('native-narrow')
        subprocess.run([exe, 'windowsize', xid, '1280', '800'], env=env, check=True)

    def put_snapshot(self, runtime, snapshot, archive):
        reported = runtime.get('database_path')
        if not reported:
            raise RuntimeError('IPC did not provide database_path: ' + literal(runtime))
        path = Path(reported).resolve()
        if not path.is_relative_to(self.root / 'app-data'):
            raise RuntimeError(f'Will not touch path outside isolated XDG data: {path}')
        quarantine = self.root / archive
        quarantine.mkdir(exist_ok=True)
        for file in [path, Path(str(path) + '-wal'), Path(str(path) + '-shm')]:
            if file.exists():
                shutil.move(file, quarantine / file.name)
        backup(snapshot, path)
        return path

    def stop(self, view, external=False):
        previous = self.status(view)
        self.click(view, '断开连接' if external else '停止服务')
        wait(lambda: not self.status(view).get('running'), 'service did not stop')
        for key in ['origin', 'index_origin']:
            origin = previous.get(key)
            if origin and origin.startswith('http://127.0.0.1:') and (key != 'index_origin' or not external):
                wait(lambda: self.closed(origin), 'listener remains: ' + origin)
        return previous

    def closed(self, url):
        endpoint = urlsplit(url)
        try:
            with socket.create_connection((endpoint.hostname, endpoint.port), timeout=0.4):
                return False
        except OSError:
            return True

    def window_id(self, window):
        tree = subprocess.check_output(['xwininfo', '-root', '-tree'], env=self.env, text=True)
        aliases = {'Hacash Desktop': 'Hacash 桌面', 'Hacash Desktop · Offline Wallet': 'Hacash 桌面 · 离线钱包'}
        names = '|'.join(map(re.escape, [window, aliases.get(window, window)]))
        return re.search(r'(0x[0-9a-f]+) "(?:' + names + ')"', tree)[1]

    def process_close(self, process, window):
        xid = self.window_id(window)
        subprocess.run(['/usr/bin/python3', str(HELPERS / 'x11-close.py'), xid], env=self.env, check=True)
        process.wait(timeout=15)


def check_fences(app, view):
    values = app.evaluate(view, '''const checks={}; for (const [cmd,args] of Object.entries({node_snapshot:{},explorer_settings:{},
      save_explorer_settings:{settings:{mode:'none'}},explorer_status:{},start_explorer:{},stop_explorer:{},set_index_paused:{paused:true},
      launch_embedded_explorer:{query:null},open_offline_wallet:{},desktop_locale:{},set_desktop_locale:{locale:'en-US'}})) {
      try { await window.__TAURI_INTERNALS__.invoke(cmd,args);checks[cmd]=false; } catch { checks[cmd]=true; }
    } return checks;''')
    assert all(values.values()), values
    return values


def run_online(app):
    args = app.args
    process, view = app.launch('online')
    wait(lambda: app.evaluate(view, 'if (!document.querySelector(`a[href="#explorer"]`)) return false; location.hash="#explorer";return true;'), 'no Explorer navigation link')
    assert app.evaluate(view, 'return document.documentElement.lang === "en-US";')
    app.language(view, 'zh-CN')
    wait(lambda: app.evaluate(view, 'return document.body.innerText.includes("主网全节点地址");'), 'no Explorer controls')
    app.field(view, '主网全节点地址', args.fullnode)
    app.screenshot('native-no-index')
    app.click(view, '启动服务')
    none = app.until_status(view, lambda state: state.get('origin'), 'node-only Explorer failed to start')
    app.click(view, '打开浏览器')
    origin = none['origin']
    child = wait(lambda: next((path for url, path in app.targets().items() if url.startswith(origin)), None), 'no isolated Explorer window')
    fences = check_fences(app, child)
    wait(lambda: app.evaluate(child, 'return typeof Vue !== "undefined";'), 'Explorer Vue did not load')
    child_check = app.evaluate(child, '''const wasm=await fetch('/sdk/hacash_sdk.wasm'); const block=await fetch('/block/63448');
      return {wasm:!!(await WebAssembly.compile(await wasm.arrayBuffer())),block:(await block.text()).includes('0000000010311ee0')};''')
    assert all(child_check.values()), child_check
    app.evaluate(view, '''const field=document.querySelector('.topbar input');field.value='63448';
      field.dispatchEvent(new Event('input',{bubbles:true}));field.form.requestSubmit();return true;''')
    wait(lambda: app.targets().get(origin + '/block/63448'), 'desktop search did not navigate the existing Explorer window')
    child_check['main_window_search'] = '/block/63448'
    app.stop(view)
    app.record(none=none, separate_window=child_check, separate_window_ipc_rejected=fences)

    settings = app.evaluate(view, 'return await window.__TAURI_INTERNALS__.invoke("explorer_settings");')
    light_blocks = settings['draft']['light_blocks']
    assert light_blocks == 2016, settings
    app.select(view, 'light')
    app.click(view, '启动服务')
    def with_checkpoint(minimum=1):
        state = app.status(view)
        return state if (state.get('checkpoint_height') or 0) >= minimum else None
    scanning = wait(with_checkpoint, 'fresh light scan did not commit a block', 90)
    first_light = max(1, scanning['target_height'] - light_blocks + 1)
    assert scanning['first_height'] == first_light, scanning
    app.status_text(view, '扫描中')
    app.screenshot('native-scanning')
    app.click(view, '暂停扫描')
    paused = app.until_status(view, lambda state: state['phase'] == 'paused', 'scan did not safely pause')
    time.sleep(2)
    still_paused = app.status(view)
    assert still_paused['checkpoint_height'] == paused['checkpoint_height'] and still_paused['origin'] == paused['origin'], (paused, still_paused)
    assert not app.closed(paused['origin']), paused
    app.status_text(view, '已暂停')
    app.screenshot('native-paused')
    app.language(view, 'en-US')
    app.status_text(view, 'Paused')
    translated_pause = app.status(view)
    assert translated_pause['origin'] == paused['origin'] and translated_pause['checkpoint_height'] == paused['checkpoint_height'], translated_pause
    app.screenshot('native-paused-english')
    app.language(view, 'zh-CN')
    app.click(view, '继续扫描')
    continued = wait(lambda: with_checkpoint(paused['checkpoint_height'] + 1), 'paused scan did not continue', 45)
    first_stop = app.stop(view)
    persisted_checkpoint = read_checkpoint(Path(first_stop['database_path']))
    assert persisted_checkpoint['first_height'] == first_light, persisted_checkpoint
    assert persisted_checkpoint['height'] >= continued['checkpoint_height'], persisted_checkpoint
    app.click(view, '启动服务')
    resumed = wait(lambda: with_checkpoint(persisted_checkpoint['height'] + 1), 'light scan did not resume', 90)
    app.stop(view)
    app.record(fresh=scanning, paused=paused, continued=continued, stopped_checkpoint=persisted_checkpoint, resumed=resumed)
    light_file = app.put_snapshot(resumed, args.light, 'fresh-light-copy')
    app.click(view, '启动服务')
    light = app.until_status(view, lambda state: state.get('phase') == 'caught_up', 'restored light index did not catch up', 90)
    app.status_text(view, '已追平')
    app.screenshot('native-light-caught-up')
    app.stop(view)
    assert light['first_height'] == read_checkpoint(light_file)['first_height'], light
    app.record(light=light)

    app.select(view, 'full')
    app.click(view, '保存配置')
    initial_full = app.until_status(view, lambda state: state['mode'] == 'full' and state.get('database_path'), 'full database path unavailable')
    full_file = app.put_snapshot(initial_full, args.full, 'fresh-full-copy')
    app.click(view, '启动服务')
    full = app.until_status(view, lambda state: state.get('phase') == 'caught_up', 'restored full index did not catch up', 90)
    app.status_text(view, '已追平')
    app.screenshot('native-full-caught-up')
    app.stop(view)
    assert full['first_height'] == read_checkpoint(full_file)['first_height'] == 1, full
    app.record(full=full)

    app.select(view, 'external')
    app.field(view, 'Hascan V1 服务地址', args.external)
    app.click(view, '连接服务')
    external = app.until_status(view, lambda state: state.get('phase') in ['connected', 'running', 'ready'] and state.get('origin') and state.get('checkpoint_height'),
                                'external service did not connect', 30)
    app.status_text(view, '已连接')
    app.screenshot('native-external')
    app.narrow_screenshot(view)
    app.stop(view, external=True)
    app.click(view, '连接服务')
    final = app.until_status(view, lambda state: state.get('origin'), 'external reconnect failed')
    app.process_close(process, 'Hacash Desktop')
    assert app.closed(final['origin']), final
    app.record(external=external, ports_released=True)
    # The external service itself belongs to the acceptance harness and must remain up.
    assert not app.closed(args.external + '/v1/status')
    process, view = app.launch('online')
    configured = app.evaluate(view, 'return await window.__TAURI_INTERNALS__.invoke("explorer_settings");')
    assert configured['draft']['mode'] == 'external' and configured['draft']['external_hascan_url'] == args.external, configured
    app.process_close(process, 'Hacash Desktop')
    return {'none': none, 'separate_window': child_check, 'separate_window_ipc_rejected': fences,
            'fresh': scanning, 'paused': paused, 'continued': continued, 'stopped_fresh': first_stop,
            'stopped_checkpoint': persisted_checkpoint, 'resumed': resumed, 'light': light, 'full': full,
            'light_database': str(light_file), 'full_database': str(full_file), 'external': external,
            'persisted_restart': configured['draft'], 'ports_released': True}


def run_offline(app):
    process, view = app.launch('offline')
    wait(lambda: app.evaluate(view, 'return document.body.innerText.includes("Offline wallet");'), 'English offline UI missing')
    app.language(view, 'zh-CN')
    commands = check_fences(app, view)
    assets = app.evaluate(view, 'return performance.getEntriesByType("resource").map(r=>r.name);')
    assert all(url.startswith('tauri://localhost/') for url in assets), assets
    assert len(app.targets()) == 1, app.targets()
    app.screenshot('native-offline', 'Hacash Desktop · Offline Wallet')
    app.language(view, 'en-US')
    assert app.evaluate(view, 'return document.title === "Hacash Desktop · Offline Wallet";')
    app.screenshot('native-offline-english', 'Hacash Desktop · Offline Wallet')
    assert check_fences(app, view) == commands
    app.process_close(process, 'Hacash Desktop · Offline Wallet')
    offline_data = app.root / 'app-data-offline/org.hacash.desktop'
    assert not (offline_data / 'sample-b').exists() and not (offline_data / 'explorer').exists()
    return {'offline_ipc_rejected': commands, 'assets': assets, 'only_offline_window': True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--support', type=Path, help='Optional sysroot directory for Xvfb and xdotool if absent on PATH')
    parser.add_argument('--output', required=True, type=Path, help='New isolated output/workspace directory')
    parser.add_argument('--node', default='node', help='Node.js executable used only by the inspector')
    parser.add_argument('--fullnode', default='http://127.0.0.1:8081')
    parser.add_argument('--external')
    parser.add_argument('--light', type=Path)
    parser.add_argument('--full', type=Path)
    parser.add_argument('--offline-only', action='store_true')
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if args.support:
        args.support = args.support.resolve()
    if not args.offline_only:
        assert args.light and args.full and args.external
        assert loopback_url(args.fullnode) and loopback_url(args.external), 'Acceptance upstreams must be loopback HTTP services'
    assert not (args.output / 'app-data').exists() and not (args.output / 'app-data-offline').exists(), 'Use a fresh acceptance output directory'
    with contextlib.ExitStack() as cleanup:
        app = Harness(args, cleanup)
        result = run_offline(app) if args.offline_only else run_online(app)
        (app.root / 'report.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
