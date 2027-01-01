#!/usr/bin/env python3
"""Real candidate UI against two memory-only local fixtures. No mainnet traffic."""
import argparse
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shlex
import socket
import subprocess
import sys
import time
import urllib.request

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('handoff', Path(__file__).with_name('wallet-handoff.py'))
ui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ui)
wait = ui.LINUX.wait
client = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get(port, query):
    with client.open(f'http://127.0.0.1:{port}/{query}', timeout=4) as response:
        return json.load(response)


def new_signer(b, output):
    _, view = b.launch('offline')
    b.language(view, 'en-US')
    b.status(view, 'No wallet yet')
    b.click(view, 'Create encrypted wallet')
    b.secret('Create encrypted wallet', ui.P1.VAULT_PASSWORD, ui.P1.VAULT_PASSWORD)
    b.status(view, 'Unlocked')
    b.click(view, 'Create random account')
    b.field(view, 'Label (optional)', 'Disposable')
    b.click(view, 'Continue in native window')
    b.text(view, 'Randomly generated')
    b.click(view, 'Confirm and save')
    b.confirm('Confirm account address')
    address, = b.wait_accounts(view, 1)
    b.click(view, 'Encrypted backup')
    b.click(view, 'Export encrypted backup')
    b.choose_file('Save encrypted wallet backup', output.with_suffix('.hacbackup'))
    b.text(view, 'Encrypted backup exported.')
    b.click(view, 'Public address handoff')
    assert b.evaluate(view, "const i=document.querySelector('.wallet-export-list input');i.click();return i.checked;")
    b.click(view, 'Export public addresses')
    b.choose_file('Save public watch accounts', output)
    b.text(view, 'Public addresses exported.')
    b.click(view, 'Transaction signing')
    return view, address


def check_inflight(a, view, draft, address):
    a.click(view, 'Back to wallet')
    ui.select_account(a, view, address)
    ui.route(a, view, '#/wallet/transfer')
    wait(lambda: a.evaluate(view, "return !!document.querySelector('#transfer-heading')?.getClientRects().length;"),
         'transfer view unavailable')
    a.field(view, 'Recipient address', ui.R_ADDRESS)
    a.field(view, 'Amount (HAC)', '1.25')
    a.field(view, 'Fee (HAC)', '0.001')
    a.click(view, 'Continue to review')
    a.text(view, 'Possible duplicate payments × 1')
    a.text(view, address + ' · 1.251')
    a.click(view, 'Confirm the details above')
    button = """const b=[...document.querySelectorAll('button')].find(
        b=>b.getClientRects().length && b.textContent.trim()==='Save draft and export');return b.disabled;"""
    assert a.evaluate(view, button)
    a.evaluate(view, """document.querySelector('.action-row .notice input[type=checkbox]').click();return true;""")
    wait(lambda: not a.evaluate(view, button), 'acknowledgment did not enable draft review')
    # Follow the existing payment without exporting or submitting another.
    assert a.evaluate(view, f"""const link=document.querySelector('a[href="#/wallet/txcenter?draft={draft}"]');
        if(!link)return false;link.click();return true;""")
    a.text(view, 'Submitted')
    print('Pending balance, duplicate warning, acknowledgement and original draft verified', flush=True)


def mine_blocks(worker, private):
    config = private / 'poworker.ini'
    config.write_text('[worker]\nconnect = 127.0.0.1:8082\nblock_interval_ms = 5000\n'
                      f'threads = 1\nnonce_chunk = 4096\npending_dir = {private}/pending\n')
    with (private / 'mining.log').open('w') as output:
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.monotonic()
        observed = []
        proc = subprocess.Popen([worker, '--config', config], cwd=private, stdout=output, stderr=output)
        try:
            def height_ready():
                assert proc.poll() is None, 'poworker stopped'
                height = get(8082, 'status').get('height', 0)
                if height > len(observed):
                    assert height == len(observed) + 1
                    observed.append(round(time.monotonic() - start, 3))
                return height >= 5
            wait(height_ready, 'PoW did not advance', timeout=90)
            elapsed = time.monotonic() - start
        finally:
            proc.terminate()
            proc.wait(timeout=15)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = round(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, 6)
    tip = get(8082, 'status')['height']
    wait(lambda: get(8083, 'status').get('height') == tip, 'P2P did not replicate the blocks', timeout=45)
    blocks = [get(8082, f'block?height={h}') for h in range(1, tip + 1)]
    stamps = [b['timestamp'] for b in blocks]
    intervals = [b-a for a,b in zip(stamps, stamps[1:])]
    for b in blocks:
        assert get(8083, 'block?height=' + str(b['height']))['hash'] == b['hash']
    print('Test PoW', tip, intervals, 'CPU seconds', cpu, flush=True)
    assert 4.9 <= elapsed / tip <= 6.0
    assert all(4 <= delta <= 7 for delta in intervals)
    assert cpu < elapsed * 0.1
    return dict(tip=tip, intervals=intervals, observed_seconds=observed, cpu_seconds=cpu, wall_seconds=round(elapsed, 3))


def run(args, cleanup):
    private = args.output
    wrapper = private / 'candidate'
    wrapper.write_text('#!/bin/sh\nexec ' + shlex.quote(str(args.binary.resolve())) + ' --mainnet-payments "$@"\n')
    wrapper.chmod(0o700)
    args.binary = wrapper
    a, b = (ui.role(args, cleanup, role) for role in ('a', 'b'))
    public = private / 'sender.hacwatch'
    bv, address = new_signer(b, public)
    print('Disposable signer ready', flush=True)
    fixture = subprocess.Popen([str(args.sandbox.resolve()), address], stdin=subprocess.PIPE)
    def stop_pair():
        fixture.stdin.close()
        fixture.wait(timeout=20)
    cleanup.callback(stop_pair)
    wait(lambda: all(get(port, 'status')['sync'] == 'synced' for port in (8082, 8083)), 'local pair not ready', timeout=60)
    print('Two Next peers ready', flush=True)
    _, av = a.launch('online')
    a.language(av, 'en-US')
    ui.route(a, av, 'wallet')
    a.click(av, 'Import public addresses')
    a.choose_file('Open public watch accounts', public)
    a.confirm('Confirm watch account import')
    assert a.wait_accounts(av, 1) == [address]
    ui.route(a, av, '#/wallet/txcenter')
    a.evaluate(av, """const i=document.querySelector('input[placeholder="http://127.0.0.1:8082"]');
      i.closest('details').open=true;i.value='http://127.0.0.1:8082';
      i.dispatchEvent(new Event('input',{bubbles:true}));return true;""")
    a.click(av, 'Review node and permissions')
    title = 'Confirm wallet node and permissions'
    a.focus(title)
    a.key('key', '--clearmodifiers', '--delay', '150', 'Tab', 'Return')
    a.expect_closed(title)
    a.text(av, 'Live mainnet payments')
    ui.check_balances(a, av, [('sender', address, '1000000000')])
    print('Synthetic balance verified', flush=True)
    request, signed = private / 'test.hacunsigned', private / 'test.hacsigned'
    draft = ui.create_a(a, av, request, sender=address, profile='hac-mainnet-v1')
    print('Candidate unsigned file created', flush=True)
    ui.open_file(b, bv, request)
    ui.append(b, bv, 'Disposable', ('Signed 0/1', 'Signed 1/1'))
    ui.export_b(b, bv, signed, 'signed')
    ui.import_a(a, av, signed, 'Ready to broadcast')
    print('Offline return matched', flush=True)
    def record():
        rows = a.evaluate(av, 'return await window.__TAURI_INTERNALS__.invoke("watch_tx_list",{filter:{}});')
        return next((row for row in rows['records'] if row['draftId'] == draft), None)
    tx = wait(record, 'signed draft missing')
    assert tx['profile'] == 'hac-mainnet-v1'
    query = 'transaction?id=' + tx['txId'] + '&include=body'
    for port in (8082, 8083):
        assert get(port, query).get('err') == 'transaction not found'
    a.screenshot('ready', ui.P1.ONLINE)
    a.click(av, 'Review and broadcast')
    ui.sign_confirm(a, 'Confirm transaction broadcast')
    a.text(av, 'Waiting for inclusion.')
    a.screenshot('submitted', ui.P1.ONLINE)
    for port in (8082, 8083):
        wait(lambda: get(port, query).get('pending') is True, 'signed payment missing from memory pool')
        pending = get(port, query)
        assert (pending['id'], pending['hash']) == (tx['txId'], tx['txHash'])
        assert pending['body'] == json.loads(signed.read_text())['tx_hex']
    a.click(av, 'Re-check')
    wait(lambda: (record() or {}).get('status') == 'submitted', 'pool lookup failed')
    ui.check_balances(a, av, [('sender', address, '1000000000')])
    print('Candidate preflight, send, independent TCP pool receipt and lookup passed', flush=True)
    check_inflight(a, av, draft, address)
    proof = mine_blocks(args.worker.resolve(), private)
    for port in (8082, 8083):
        included = get(port, query)
        assert included['pending'] is False and included['stable'] is True
        assert included['block']['height'] == 1 and included['confirmations'] == proof['tip'] - 1
        assert (included['id'], included['hash']) == (tx['txId'], tx['txHash'])
        assert included['body'] == json.loads(signed.read_text())['tx_hex']
        recipient = get(port, 'balance?unit=zhu&address=' + ui.R_ADDRESS)
        assert int(recipient['list'][0]['hacash']) == 125000000
    # A visible transaction center should pick up confirmations without a
    # second submission, a manual lookup or inspector calls into the journal.
    a.text(av, 'Confirmed')
    wait(lambda: a.evaluate(av, '''return document.querySelector('[data-testid="tx-progress"]')
        ?.innerText.includes('Stable');'''), 'stable receipt did not appear automatically', timeout=45)
    a.screenshot('confirmed', ui.P1.ONLINE)
    a.click(av, 'View payer account')
    a.click(av, 'Check balance')
    wait(lambda: a.evaluate(av, '''return document.querySelector('[data-testid="account-balance"]')
        ?.textContent.trim() === '8.74900000001 HAC';'''), 'wrong displayed balance', timeout=35)
    a.text(av, '42')
    a.screenshot('balance', ui.P1.ONLINE)
    def stable_receipt():
        row = record()
        return row if row and row['status'] == 'confirmed' and row['stable'] else None
    confirmed = wait(stable_receipt, 'stable wallet record missing', timeout=45)
    assert confirmed['status'] == 'confirmed' and confirmed['stable'] is True
    assert confirmed['includedBlockHash'] == included['block']['hash']
    assert confirmed['includedHeight'] == 1 and confirmed['confirmations'] == proof['tip']
    ui.check_balances(a, av, [('sender', address, '874900000')])
    def call(cmd, **args):
        return a.evaluate(av, f'return await window.__TAURI_INTERNALS__.invoke({json.dumps(cmd)},{json.dumps(args)});')
    final = call('watch_balance', address=address, explicit=True)
    assert final['zhuFraction'] == '001' and final['holdings']['satoshi'] == '42'
    print('Stable receipt, transaction, confirmations, payer and recipient balances verified', flush=True)
    # The network's only payment is now in a stable block. Index from height one.
    settings = call('explorer_settings')['draft']
    call('save_explorer_settings', settings=settings | dict(mode='full', fullnode_url='http://127.0.0.1:8082'))
    call('start_explorer')
    def ranked():
        state = call('explorer_status')
        assert not state.get('error') and not state.get('ranking_error'), state.get('error') or state.get('ranking_error')
        return state if state.get('ranking_state') == 'ready' else None
    state = wait(ranked, 'stable payment rankings missing', timeout=60)
    assert state['ranking_height'] >= 1 and state['first_height'] == 1
    def top(coin):
        with client.open(state['origin'] + '/api/ranking/top100?coin=' + coin, timeout=10) as response:
            return json.load(response)
    sat = top('BTC')
    assert sat['atomic'] == ['42'] and sat['list'][0][0] == address
    hac = top('HAC')
    payer = [row[0] for row in hac['list']].index(address)
    assert hac['atomic'][payer] == '874900000' and hac['zhu_fraction'][payer] == '001'
    call('stop_explorer')
    print('Verified fractional HAC and 42 SAT after mining in the full index', flush=True)
    (private / 'report.json').write_text(json.dumps(dict(profile=tx['profile'], network=['lo'],
        signature='offline', preflight=True, pending_on_two_nodes=True, mined=True, full_index=True, sub_zhu=True, sat=42, duplicate_warning=True, public_submission=False, gui_balance='8.74900000001', auto_confirmation=True, pow=proof, confirmations=confirmed['confirmations'])))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--worker', type=Path, required=True)
    parser.add_argument('--sandbox', type=Path, required=True)
    parser.add_argument('--support', type=Path)
    parser.add_argument('--node', default='node')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    if not __debug__ or socket.if_nameindex() != [(1, 'lo')] or not args.output.is_relative_to(Path('/tmp')):
        parser.error('Use a loopback-only namespace and a fresh temporary directory')
    if not args.worker.is_file() or not args.sandbox.is_file() or not args.binary.is_file():
        parser.error('Build the desktop, isolated pair and testsleep poworker first')
    version = subprocess.check_output([args.worker.resolve(), '--version'], text=True)
    if 'testsleep=true' not in version or 'poworker' not in version:
        parser.error('Use poworker with the testsleep feature')
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    with contextlib.ExitStack() as cleanup:
        run(args, cleanup)
