"""Shared WebKit handoff operations for isolated wallet acceptance tests."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('wallet_linux', Path(__file__).with_name('wallet-linux.py'))
P1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P1)
LINUX = P1.linux
R_ADDRESS = '1FHAnJL6SpUF4AtdLcrmWe9JQRxthbgDqh'

def role(args, cleanup, name):
    return P1.WalletHarness(argparse.Namespace(binary=args.binary, support=args.support, node=args.node,
                                              output=args.output / name), cleanup)


def sign_confirm(app, operation):
    prefix = 'Hacash Watch Wallet' if operation == 'Confirm transaction broadcast' else 'Hacash Offline Wallet'
    title = f'{prefix} · {operation}'
    app.focus(title)
    app.key('key', '--clearmodifiers', '--delay', '150', 'Tab', 'Tab', 'Return')
    app.expect_closed(title)


def open_file(app, view, path):
    app.click(view, 'Inspect transaction')
    app.choose_file('Open transaction file', path)


def append(app, view, label, expected):
    app.text(view, expected[0])
    assert app.evaluate(view, f'''const s=document.querySelector('.tx-account-field select');
      const option=[...s.options].find(o=>o.textContent.includes({LINUX.literal(label)}));
      if(!option||option.disabled)return false;s.value=option.value;s.dispatchEvent(new Event('change',{{bubbles:true}}));return true;''')
    app.click(view, f'Append signature with {label}')
    sign_confirm(app, 'Confirm transaction signature')
    app.text(view, expected[1])


def export_b(app, view, path, stage):
    app.click(view, 'Export signed transaction' if stage == 'signed' else 'Export partial transaction')
    app.choose_file('Save transaction file', path)
    app.text(view, 'The transaction file for this stage was exported.')
    assert path.is_file()


def select_account(app, view, address):
    LINUX.wait(lambda: app.evaluate(view, f'''const b=[...document.querySelectorAll('.wallet-account-list button')].find(
      el=>el.getClientRects().length&&el.querySelector('code')?.textContent.trim()==={LINUX.literal(address)});
      if(!b)return false;b.click();return true;'''), 'select visible watch account')


def route(app, view, name):
    app.evaluate(view, f"location.hash={LINUX.literal(name)};return true;")


def create_a(app, view, filename, *, sender, profile, fee_payer=None, check_generation=False):
    app.click(view, 'Back to wallet')
    select_account(app, view, sender)
    route(app, view, '#/wallet/transfer')
    LINUX.wait(lambda: app.evaluate(view, "return !!document.querySelector('#transfer-heading')?.getClientRects().length;"), 'transfer view visible')
    app.text(view, sender)
    app.field(view, 'Recipient address', R_ADDRESS)
    app.field(view, 'Amount (HAC)', '1.25')
    app.field(view, 'Fee (HAC)', '0.001')
    if fee_payer:
        assert app.evaluate(view, f'''const sel=[...document.querySelectorAll('label.field')].find(l=>l.textContent.includes('Fee payer')).querySelector('select');
          sel.value={LINUX.literal(fee_payer)};sel.dispatchEvent(new Event('change',{{bubbles:true}}));return sel.value==={LINUX.literal(fee_payer)};''')
    app.click(view, 'Continue to review')
    app.text(view, 'Review the transfer')
    app.click(view, 'Confirm the details above')
    if check_generation:
        generation = app.evaluate(view, 'return document.querySelector("section[aria-labelledby=transfer-heading]").dataset.sourceGeneration;')
        LINUX.wait(lambda: app.evaluate(view, f'''const panel=document.querySelector('section[aria-labelledby=transfer-heading]');
          return !!panel.dataset.sourceGeneration&&panel.dataset.sourceGeneration!=={LINUX.literal(generation)};'''),
                   'Wallet did not observe another source snapshot while reviewing', timeout=20)
    app.text(view, 'Review the transfer')
    assert app.evaluate(view, "return [...document.querySelectorAll('button')].some(b=>b.getClientRects().length&&!b.disabled&&b.textContent.trim()==='Save draft and export');")
    app.click(view, 'Save draft and export')
    app.click(view, 'Save draft and export file')
    app.choose_file('Export unsigned transaction', filename)
    app.text(view, 'Unsigned transaction exported.')
    shell = json.loads(filename.read_text())
    assert shell['stage'] == 'unsigned'
    assert shell['profile'] == profile
    app.click(view, 'Start another')
    return shell['draft_id']


def import_a(app, view, filename, status):
    route(app, view, '#/wallet/txcenter')
    app.click(view, 'Import signed return')
    app.choose_file('Open signed transaction file', filename)
    app.text(view, status)


def check_balances(app, view, expected):
    balances = {}
    for role_name, address, amount in expected:
        report = app.evaluate(view, f'return await window.__TAURI_INTERNALS__.invoke("watch_balance",{{address:{LINUX.literal(address)},explicit:true}});')
        assert report['state'] == 'value' and report['amountZhu'] == amount
        balances[role_name] = amount
    return balances
