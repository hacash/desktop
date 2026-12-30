#!/usr/bin/env python3
"""Exercise the installed desktop read path against an existing local Next node."""
import argparse
import contextlib
import importlib.util
import json
from pathlib import Path
from decimal import Decimal, getcontext
import shlex
import shutil
import sys
import urllib.request

getcontext().prec = 540
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('wallet', Path(__file__).with_name('wallet-linux.py'))
wallet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wallet)
wait = wallet.linux.wait


def run(app, origin):
    if args.managed_store:
        root = app.root / 'app-data/org.hacash.desktop'
        root.mkdir(parents=True)
        shutil.copytree(args.managed_store, root / 'mainnet')
        launcher = app.root / 'test-local-peer'
        launcher.write_text('#!/bin/sh\nexec ' + shlex.quote(str(args.binary)) + ' --local-peer "$@"\n')
        launcher.chmod(0o700)
        app.args.binary = launcher
    process, view = app.launch('online')
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def get(url):
        with client.open(url, timeout=12) as response:
            return json.load(response)

    def call(command, **args):
        return app.evaluate(view, f'return await window.__TAURI_INTERNALS__.invoke({json.dumps(command)},{json.dumps(args)});')

    if args.managed_store or args.fresh_peer:
        config = call('node_snapshot')
        assert config['phase'] == 'stopped' and config['url'] == origin
        app.language(view, 'en-US')
        def navigate(page):
            return app.evaluate(view, f"""const a=document.querySelector('a.nav-item[href="#{page}"]');
                if(!a)return false;a.click();return true;""")
        assert navigate('node')
        app.text(view, 'Local peer only')
        if args.fresh_peer:
            assert not config['local_peer_locked']
            assert app.evaluate(view, """const peer=document.querySelectorAll('input[name=sync-peer]')[1];
                peer.click();return peer.checked;""")
        else:
            assert config['local_peer'] and config['local_peer_locked']
        app.screenshot('peer-selected', wallet.ONLINE)
        app.click(view, 'Start node')
        observed = set()
        def synced():
            state = call('node_snapshot')
            assert state['phase'] != 'failed', state.get('error')
            assert state['local_peer']
            if state.get('sync_target') and state['height'] and state['sync'] in ('synchronizing', 'publishing'):
                bucket = int(state['height']) * 4 // state['sync_target']
                if bucket not in observed:
                    print('Sync', state['height'], '/', state['sync_target'], flush=True)
                    app.screenshot(f'peer-sync-{bucket}', wallet.ONLINE)
                    observed.add(bucket)
            return state if state.get('sync') == 'synced' and len(state.get('peers', [])) == 1 else None
        node = wait(synced, 'managed peer not synced', timeout=7200 if args.fresh_peer else 180)
        assert node['sync_target'] and int(node['height']) >= node['sync_target']
        app.text(view, 'Configure Explorer')
        app.screenshot('peer-synced', wallet.ONLINE)
        print('Managed local peer synced', node['height'], node['stable'], flush=True)
        assert navigate('explorer')
        mode = 'full' if args.full else 'light'
        app.select(view, mode)
        if not args.full:
            app.evaluate(view, f"""const input=document.querySelector('.explorer-config input[type=number]');
                input.value={int(args.blocks)};input.dispatchEvent(new Event('input',{{bubbles:true}}));return true;""")
        app.click(view, 'Save, start and open')
        wait(lambda: any(url.startswith('http://127.0.0.1:') for url in app.targets()), 'Explorer window not opened', timeout=60)
    else:
        draft = call('explorer_settings')['draft']
        call('save_explorer_settings', settings=draft | dict(fullnode_url=origin, mode='full' if args.full else 'light', light_blocks=args.blocks))
        call('start_explorer')

    def published():
        state = call('explorer_status')
        if state.get('error') or state.get('ranking_error'):
            raise ValueError(state.get('error') or state.get('ranking_error'))
        return state if state['ranking_height'] and state['ranking_state'] == 'ready' else None

    status = wait(published, 'ranking not ready', timeout=1800 if args.full else 180)
    call('set_index_paused', paused=True)
    wait(lambda: call('explorer_status')['phase'] == 'paused', 'pause failed')
    status = call('explorer_status')
    checkpoint = status['checkpoint_height']
    block = get(f'{origin}/block?height={checkpoint}')
    result = {}
    displayed = {}
    for coin in ('HAC', 'BTC', 'HACD'):
        data = get(status['origin'] + '/api/ranking/top100?coin=' + coin)
        assert data['ranking_height'] == checkpoint and data['ranking_hash'] == block['hash']
        assert data['ranking_scope'] == 'indexed_accounts'
        assert data['num'] <= 100
        if args.full:
            assert status['first_height'] == 1
        elif checkpoint > args.blocks:
            assert data.get('partial') and status['first_height'] == checkpoint - args.blocks + 1
        assert len(data['atomic']) == len(data['zhu_fraction'])
        amounts = [Decimal(whole + '.' + (tail or '0')) for whole, tail in zip(data['atomic'], data['zhu_fraction'])]
        if coin != 'HAC':
            assert not any(data['zhu_fraction'])
        assert len(amounts) == data['num'] == len(data['list'])
        assert amounts == sorted(amounts, reverse=True) and all(n > 0 for n in amounts)
        addresses = [r[0] for r in data['list']]
        assert len(set(addresses)) == len(addresses)
        keys = list(zip([-amount for amount in amounts], addresses))
        assert keys == sorted(keys)
        if addresses:
            rows = get(origin + '/balance?confirm=true&unit=zhu&address=' + ','.join(addresses))
            assert rows['hash'] == block['hash'] and rows['height'] == checkpoint
            assert [r['address'] for r in rows['list']] == addresses
            field = {'HAC': 'hacash', 'BTC': 'satoshi', 'HACD': 'diamond_count'}[coin]
            assert [Decimal(r[field]) for r in rows['list']] == amounts
        result[coin] = data['num']
        scale = 1 if coin == 'HACD' else 100000000
        displayed[coin] = [[address, str(Decimal(amount)/scale)] for address, amount in zip(addresses, amounts)]
        if coin == 'HAC':
            address = data['list'][0][0]
    print('Verified rankings', checkpoint, result, flush=True)
    app.language(view, 'en-US')
    assert app.evaluate(view, """document.querySelector('a.nav-item[href="#wallet"]').click();return true;""")
    app.click(view, 'Add watch address')
    app.field(view, 'Public address', address)
    app.field(view, 'Label (optional)', 'Public indexed address')
    app.click(view, 'Add to accounts')
    assert app.wait_accounts(view, 1) == [address]
    managed = args.managed_store or args.fresh_peer
    if managed:
        app.click(view, 'Use local node')
    else:
        app.evaluate(view, f"""window.testSource=undefined;window.__TAURI_INTERNALS__.invoke('wallet_source_save',
          {{config:{{kind:'next-http',url:{json.dumps(origin)},locale:'en-US'}}}}).then(s=>window.testSource=s,
          e=>window.testSource={{error:JSON.stringify(e)}});return true;""")
    title = 'Confirm wallet node and permissions'
    app.focus(title)
    app.key('key', '--clearmodifiers', '--delay', '150', 'Tab', 'Return')
    app.expect_closed(title)
    source = call('wallet_source_status') if managed else wait(
        lambda: app.evaluate(view, 'return window.testSource || null;'), 'no source selection')
    assert 'error' not in source, source.get('error')
    snapshot = source['snapshot'] or wait(lambda: call('wallet_source_status')['snapshot'], 'wallet source unavailable')
    assert snapshot['synced'] is (not args.offline_snapshot)
    assert snapshot['chainIdentityVerified'] and 'submit' not in snapshot['capabilities']
    app.text(view, 'Not checked')
    app.click(view, 'Check balance')
    def displayed_balance():
        return app.evaluate(view, """const value=document.querySelector('[data-testid=account-balance]').innerText;
            return value.endsWith(' HAC') ? value.slice(0,-4) : null;""")
    visible_amount = Decimal(wait(displayed_balance, 'missing GUI balance'))
    balance = call('watch_balance', address=address, explicit=True)
    assert balance['height'] is not None and balance['holdings'] is not None
    assert balance['state'] in ('zero', 'value')
    watch = get(origin + '/balance?unit=zhu&address=' + address)
    row = watch['list'][0]
    exact = Decimal(balance['amountZhu'] + '.' + (balance.get('zhuFraction') or '0'))
    assert visible_amount * 10**8 == exact == Decimal(row['hacash'])
    assert balance['holdings']['satoshi'] == row['satoshi']
    assert balance['holdings']['diamond_count'] == row['diamond_count']
    print('Wallet read-only lookup', balance['height'], flush=True)
    call('launch_embedded_explorer', query=None, detail=None)
    child = wait(lambda: next((path for url, path in app.targets().items()
                               if url.startswith(status['origin'])), None), 'missing Explorer homepage', timeout=45)
    wallet.linux.check_fences(app, child)
    for coin, tab in [('HAC', 1), ('BTC', 3), ('HACD', 2), ('HAC', 1)]:
        wait(lambda: app.evaluate(child, f'''const b = document.querySelector('#ranking .tab.t{tab}');
          if (!b || b.closest('[v-cloak]')) return false; b.click();return true;'''), 'missing ranking tab', timeout=40)
        def visible():
            return app.evaluate(child, f'''const root = document.querySelector('#ranking');
                if(!root.querySelector('.tab.t{tab}.active') || !root.innerText.includes('#{checkpoint}')) return null;
                return {{rows:[...root.querySelectorAll('.rktable .row')].map(row=>[
                    row.querySelector('.addr').textContent.trim(), row.querySelector('.amt').firstChild.textContent.trim()
                ])}};''')
        actual = wait(visible, f'{coin} ranking not visible', timeout=30)['rows']
        assert len(actual) == result[coin]
        assert all(a == b and Decimal(x) == Decimal(y) for (a,x),(b,y) in zip(actual,displayed[coin]))
    print('WebKit ranking tabs and amounts verified', flush=True)
    expected = call('explorer_settings')['draft']
    routes = [('address', address, address), ('block', str(checkpoint), block['hash'])]
    for h in range(checkpoint, max(0, checkpoint-64), -1):
        tx_ids = get(origin + '/block?height=' + str(h) + '&include=tx_ids')['tx_ids']
        if tx_ids:
            routes.append(('tx', tx_ids[0], tx_ids[0]))
            break
    for kind, value, proof in routes:
        call('launch_embedded_explorer', query=None, detail=dict(kind=kind, value=value, expected=expected))
        target = status['origin'] + '/' + kind + '/' + value
        page = wait(lambda: next((v for u,v in app.targets().items() if u.partition('?')[0] == target), None), f'missing {kind} link', timeout=40)
        wait(lambda: app.evaluate(page, 'return document.documentElement.innerHTML.includes(' +
                                  json.dumps(proof) + ');'), 'missing ' + kind + ' detail', timeout=30)
    print('Verified detail pages', [r[0] for r in routes], flush=True)
    app.record(tabs=True, exact_balance=True, sub_zhu=bool(balance.get('zhuFraction')), details=[r[0] for r in routes], ranking_height=checkpoint, block_hash=block['hash'], indexed_from=status['first_height'],
               ranks=result, wallet_height=balance['height'], synced=snapshot['synced'], submit=False)
    call('stop_explorer')
    if args.managed_store or args.fresh_peer:
        call('node_stop')
        wait(lambda: call('node_snapshot')['phase'] == 'stopped', 'managed node stop', timeout=60)
    app.process_close(process, wallet.ONLINE)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--support', type=Path)
    parser.add_argument('--node', default='node')
    parser.add_argument('--port', default=8082, type=int)
    parser.add_argument('--full', action='store_true', help='Scan from height one')
    parser.add_argument('--blocks', default=1000, type=int)
    parser.add_argument('--offline-snapshot', action='store_true', help='Expect a stopped sync source with local reads only')
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument('--fresh-peer', action='store_true', help='Sync from scratch through the local peer GUI on 127.0.0.1:3337')
    profiles.add_argument('--managed-store', type=Path, help='Copy a stopped Next fullnode database into an isolated test profile')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if (args.fresh_peer or args.managed_store) and (args.port != 8082 or args.offline_snapshot):
        parser.error('Managed node tests require port 8082 and a live local peer')
    if not (1 <= args.blocks <= 100000):
        parser.error('Choose 1 to 100000 blocks for the light index')
    if args.output.exists() or not (0 < args.port <= 65535) or not __debug__:
        parser.error('Use a fresh test directory and the port of a trusted local node')
    with contextlib.ExitStack() as cleanup:
        run(wallet.WalletHarness(args, cleanup), f'http://127.0.0.1:{args.port}')
