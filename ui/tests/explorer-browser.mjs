// Exercise the Vue surface in Chromium with IPC fixtures. No node or index requests are sent.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdir, readFile, writeFile, mkdtemp } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, extname, join, resolve } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const dist = resolve(dirname(fileURLToPath(import.meta.url)), '../dist')
const output = process.argv[2] ?? await mkdtemp(join(tmpdir(), 'hacash-desktop-browser.'))
await mkdir(output, { recursive: true })
const contentTypes = { '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css' }
const ipcFixture = `(() => {
    let saved = null;
    try { saved = JSON.parse(sessionStorage.getItem('explorer-config-test') || 'null'); } catch {}
    let settings = saved || {
      mode: 'none', runtime: 'tokio', fullnode_url: 'http://127.0.0.1:8081', external_hascan_url: null,
      contract_node_url: null, light_blocks: 2016, cache_enabled: false,
    };
    let status = { mode: settings.mode, phase: 'stopped', running: false };
    let locale = localStorage.getItem('desktop-test-locale') || 'en-US';
    const node = window.__testNode = {
      phase:'stopped',network:'Hacash Mainnet · 0',embedded:true,local_peer:false,
      url:'http://127.0.0.1:8082',directory:'/tmp/desktop/mainnet',free_gib:42,
      height:null,peers:[],sync_target:null,
    };
    window.__testInvocations = [];
    window.__testDocument = Math.random();
    window.__TAURI_INTERNALS__ = { invoke: async (cmd, args) => {
      window.__testInvocations.push([cmd, JSON.parse(JSON.stringify(args ?? {}))]);
      switch (cmd) {
        case 'desktop_locale': return locale;
        case 'set_desktop_locale':
          if (window.__rejectNextLocale) { window.__rejectNextLocale = false; throw Error('settings file inaccessible'); }
          locale = args.locale; localStorage.setItem('desktop-test-locale', locale); return locale;
        case 'node_snapshot': return {...node};
        case 'node_start':
          Object.assign(node,{phase:'running',local_peer:args.localPeer,height:'0',sync:'network_ready'});
          return {...node};
        case 'node_stop':
          Object.assign(node,{phase:'stopped',sync:null,height:null,sync_target:null});
          return {...node};
        case 'watch_status': return {accounts:[]};
        case 'wallet_source_status': return {sources:[],activeId:null,snapshot:null};
        case 'watch_tx_list': return {records:[],contacts:[],damaged:[]};
        case 'open_offline_wallet': return true;
        case 'explorer_settings': return {draft:settings,status};
        case 'explorer_status': return status;
        case 'save_explorer_settings':
          settings = args.settings; sessionStorage.setItem('explorer-config-test', JSON.stringify(settings));
          status = {...status,mode:settings.mode}; return status;
        case 'start_explorer':
          status = { mode: settings.mode, running: true, phase: settings.mode === 'external' ? 'connected' : 'indexing',
            first_height: 1, checkpoint_height: 200000, target_height: 800000, origin:'http://127.0.0.1:48001',
            index_origin: settings.external_hascan_url, database_path:'/tmp/private-test/hascan.sqlite', ranking_height: 199999 };
          return status;
        case 'stop_explorer': status = {...status, running:false, phase:'stopped',origin:null}; return status;
        case 'set_index_paused': status = {...status,phase:args.paused?'paused':'indexing'}; return status;
        case 'launch_embedded_explorer': return null;
        default: throw Error(cmd);
      }
    }}; window.isTauri = true;
    window.__setExplorerTestStatus = changes => { status = {...status, ...changes}; };
  })()`
const assets = new Set(['/index.html'])
const server = createServer(async (request, response) => {
  const url = new URL(request.url, 'http://127.0.0.1')
  const route = url.pathname
  const path = route === '/' ? '/index.html' : route
  assets.add(path)
  if (path !== '/index.html' && !/^\/assets\/[A-Za-z0-9._-]+$/.test(path)) {
    response.writeHead(404).end()
    return
  }
  try {
    response.setHeader('content-type', contentTypes[extname(path)] ?? 'application/octet-stream')
    const content = await readFile(join(dist, path))
    const mockNative = path === '/index.html' && url.searchParams.get('browser') !== '1'
    response.end(mockNative ? content.toString().replace('<head>', `<head><script>${ipcFixture}</script>`) : content)
  } catch { response.writeHead(404).end() }
})
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
const base = `http://127.0.0.1:${server.address().port}`
const profile = await mkdtemp(join(tmpdir(), 'hacash-test-chrome.'))
const browser = spawn(process.env.CHROME ?? '/usr/bin/google-chrome', [
  '--headless=new', '--disable-gpu', '--disable-background-networking', '--no-first-run',
  '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank',
], { stdio: 'ignore' })

async function until(fn, name, attempts = 160) {
  let error
  for (let i = 0; i < attempts; i++) {
    try { const result = await fn(); if (result) return result } catch (value) { error = value }
    await sleep(45)
  }
  throw new Error(name, { cause: error })
}

let socket
try {
  const port = await until(async () => (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0], 'No Chrome DevTools port', 650)
  const targets = await fetch(`http://127.0.0.1:${port}/json/list`).then(res => res.json())
  socket = new WebSocket(targets.find(tab => tab.type === 'page').webSocketDebuggerUrl)
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true })
    socket.addEventListener('error', reject, { once: true })
  })
  let next = 0
  const pending = new Map()
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data)
    const callback = pending.get(message.id)
    if (!callback) return
    pending.delete(message.id)
    if (message.error) callback.reject(new Error(message.error.message))
    else callback.resolve(message.result)
  }
  function cdp(method, params = {}) {
    const id = ++next
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject })
      socket.send(JSON.stringify({ id, method, params }))
    })
  }
  async function evaluate(expression) {
    const result = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text)
    return result.result.value
  }
  const click = text => evaluate(`(() => { const button=[...document.querySelectorAll('button')].find(item=>item.getClientRects().length && item.textContent.trim()===${JSON.stringify(text)}); if(!button||button.disabled)return false; button.click();return true; })()`)
  const radio = mode => evaluate(`(() => {const input=document.querySelector('input[name="index-mode"][value="${mode}"]'); if(!input)return false; input.click();return input.checked;})()`)
  const bodyContains = text => evaluate(`document.body.textContent.includes(${JSON.stringify(text)})`)
  const heading = title => evaluate(`document.querySelector('#main-content h1')?.textContent.trim() === ${JSON.stringify(title)}`)
  const openLanguages = async (scope = '.topbar') => {
    const selector = JSON.stringify(scope + ' .language-trigger')
    await until(() => evaluate(`document.querySelector(${selector})?.getAttribute('aria-disabled') === 'false'`), 'Language control unavailable')
    assert(await evaluate(`(() => {
      const trigger=document.querySelector(${selector})
      if (trigger.textContent.trim() || document.querySelector('.language-menu')) return false
      trigger.click()
      return true
    })()`))
    await until(() => evaluate(`(() => {
      const menu=document.querySelector('.language-menu')
      const checked=menu?.querySelectorAll('[aria-checked="true"]')
      if (checked?.length !== 1 || checked[0].lang !== document.documentElement.lang) return false
      const rect=menu.getBoundingClientRect()
      return checked[0].firstElementChild.tagName === 'svg' && rect.left >= 0 && rect.right <= innerWidth
    })()`), 'Language menu check mark or position incorrect')
  }
  const switchTo = async (language, label, scope = '.topbar') => {
    await openLanguages(scope)
    assert(await evaluate(`(() => { const button=document.querySelector(${JSON.stringify(scope)})?.querySelector('button[lang="${language}"]');
      if(!button || button.disabled)return false; button.click(); return true; })()`))
    await until(() => evaluate(`document.documentElement.lang === '${language}' && !document.querySelector('.language-menu')`), `Locale ${label} did not apply`)
  }
  const goto = path => evaluate(`(() => { location.hash=${JSON.stringify(path)}; return true; })()`)
  const put = (title, text) => evaluate(`(() => {const input=[...document.querySelectorAll('label.field')].find(el=>el.textContent.includes(${JSON.stringify(title)})).querySelector('input'); input.value=${JSON.stringify(text)}; input.dispatchEvent(new Event('input',{bubbles:true})); return input.value;})()`)
  const screenshot = async (label, width, height) => {
    await cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
    const fits = await evaluate('document.documentElement.scrollWidth <= window.innerWidth')
    assert(fits, `${label} overflows its viewport`)
    const {data} = await cdp('Page.captureScreenshot', { format: 'png', fromSurface: true })
    await writeFile(join(output, `${label}.png`), Buffer.from(data, 'base64'))
  }
  await cdp('Page.navigate', {url: `${base}/#explorer`})
  await until(() => heading('Block explorer'), 'Fresh desktop did not start in English')
  await openLanguages()
  await screenshot('language-menu', 1260, 900)
  await cdp('Input.dispatchKeyEvent', {type:'keyDown', key:'ArrowUp'})
  assert.equal(await evaluate('document.activeElement.lang'), 'zh-CN')
  await cdp('Input.dispatchKeyEvent', {type:'keyDown', key:'Escape'})
  assert(await evaluate("document.activeElement.matches('.language-trigger') && !document.querySelector('.language-menu')"))
  await openLanguages()
  await evaluate("document.body.dispatchEvent(new PointerEvent('pointerdown',{bubbles:true}))")
  await switchTo('zh-CN', 'Simplified Chinese')
  const firstDocument = await evaluate('window.__testDocument')
  await cdp('Page.reload')
  await until(async () => await evaluate(`window.__testDocument !== ${firstDocument}`) && heading('区块浏览器'), 'Saved Chinese locale missing')
  await until(() => bodyContains('保留'), 'No mode picker')
  assert(await radio('light'))
  assert.equal(await evaluate('document.querySelector("input[type=number]").value'), '2016')
  await evaluate(`document.querySelector('details.advanced-options').open = true`)
  assert.equal(await evaluate(`document.querySelector('.advanced-options select').value`), 'tokio')
  await evaluate(`(() => {
    const select = document.querySelector('.advanced-options select')
    select.value = 'async'
    select.dispatchEvent(new Event('change', { bubbles: true }))
  })()`)
  assert(await click('保存配置'))
  await until(() => bodyContains('配置已保存'), 'Settings did not save').catch(async error => {console.error(await evaluate('[document.body.innerText,window.__testInvocations]')); throw error})
  assert.equal(await evaluate(`JSON.parse(sessionStorage.getItem('explorer-config-test')).runtime`), 'async')
  assert(await click('启动服务'))
  await until(() => bodyContains('25.0%'), 'Scan percentage unavailable')
  assert(await bodyContains('600,000'))
  assert(await bodyContains('/tmp/private-test/hascan.sqlite'))
  assert(await bodyContains('199,999'))
  assert(await bodyContains('已索引地址'))
  await evaluate(`window.__setExplorerTestStatus({ranking_state:'building'})`)
  await until(() => bodyContains('生成中'), 'No ranking refresh state')
  await evaluate(`window.__setExplorerTestStatus({ranking_state:'stale',ranking_error:'Next stable balance request failed'})`)
  await until(() => bodyContains('上次快照'), 'Missing stale ranking message')
  assert(await bodyContains('Next stable balance request failed'))
  assert(await bodyContains('199,999'))
  await evaluate(`window.__setExplorerTestStatus({ranking_error:null})`)
  await screenshot('browser-light', 1260, 900)
  await evaluate(`window.__setExplorerTestStatus({checkpoint_height:384,target_height:810214});`)
  await until(() => bodyContains('<0.1%'), 'Tiny nonzero progress was rounded to zero')
  assert(await evaluate(`document.querySelector('.progress-meter span').getBoundingClientRect().width >= 2`))
  assert(await click('打开浏览器'))
  await until(() => evaluate(`window.__testInvocations.some(([cmd])=>cmd==='launch_embedded_explorer')`), 'Open command unavailable')
  assert(await click('暂停扫描'))
  await until(() => bodyContains('已暂停'), 'Pause did not update status')
  const beforeSwitch = await evaluate('({document:window.__testDocument, commands:window.__testInvocations.length})')
  await switchTo('en-US', 'English')
  assert(await heading('Block explorer'))
  assert(await bodyContains('Paused'))
  assert(await bodyContains('Resume scan'))
  assert(await bodyContains('Previous snapshot'))
  assert(await bodyContains('Indexed addresses'))
  assert(await bodyContains('809,830'))
  assert(await evaluate('window.__testDocument') === beforeSwitch.document)
  await until(() => evaluate(`window.__testInvocations.slice(${beforeSwitch.commands}).some(([cmd])=>cmd==='explorer_status')`), 'Status did not refresh after locale change')
  assert(!(await evaluate(`window.__testInvocations.slice(${beforeSwitch.commands}).some(([cmd])=>['stop_explorer','start_explorer','launch_embedded_explorer'].includes(cmd))`)))
  await screenshot('browser-explorer-english', 1260, 900)
  await screenshot('browser-explorer-english-narrow', 520, 960)
  await switchTo('zh-CN', 'Simplified Chinese')
  assert(await click('继续扫描'))
  await until(() => bodyContains('扫描中'), 'Resume did not update status')
  assert(await click('停止服务'))
  await until(() => bodyContains('已停止'), 'Stop did not update status')
  assert(await radio('external'))
  assert(await click('连接服务'))
  await until(() => bodyContains('请输入 Hascan V1 服务的 HTTP 或 HTTPS 地址。'), 'Chinese index validation missing')
  await switchTo('en-US', 'English')
  assert(await bodyContains('Enter the HTTP or HTTPS URL of a Hascan V1 service.'))
  await switchTo('zh-CN', 'Simplified Chinese')
  await put('Hascan V1 服务地址', 'http://127.0.0.1:18082')
  assert(await click('连接服务'))
  await until(() => bodyContains('已连接'), 'External link did not update status')
  assert(await bodyContains('http://127.0.0.1:18082'))
  await screenshot('browser-external-narrow', 520, 960)
  await cdp('Page.reload')
  await until(() => evaluate(`document.querySelector('input[name="index-mode"][value="external"]')?.checked`), 'Saved settings did not rehydrate')
  assert.equal(await evaluate(`document.querySelector('input[placeholder="http://127.0.0.1:18082"]').value`), 'http://127.0.0.1:18082')
  assert(await radio('full'))
  assert(await bodyContains('建立完整历史索引'))
  assert(await radio('none'))
  assert(await click('保存配置'))
  await until(() => bodyContains('生态统计和排行需要索引'), 'Node-only state did not apply')

  await goto('node')
  await until(() => heading('本机节点'), 'Missing node panel')
  await evaluate('document.querySelectorAll("input[name=sync-peer]")[1].click()')
  await screenshot('node-source', 1280, 800)
  assert(await click('启动节点'))
  await until(() => bodyContains('P2P 端口 3337'), 'Local connection help missing')
  assert.equal(await evaluate('window.__testNode.local_peer'), true)
  assert.equal(await evaluate('document.querySelector(".sync-board [role=progressbar]")'), null)
  await evaluate('Object.assign(window.__testNode,{height:"400000",sync_target:800000,sync:"synchronizing",stable:399996,peers:[{direction:"outbound",group:"other",connected_seconds:60,idle_seconds:1}]})')
  await until(() => bodyContains('50%'), 'No live peer progress')
  await screenshot('node-sync', 1280, 800)
  await screenshot('node-sync-small', 750, 640)
  await evaluate('Object.assign(window.__testNode,{height:"500000",sync:"publishing",stable:499996,tx_count:999})')
  await until(() => bodyContains('62.5%'), 'Publication lost the peer target')
  await until(() => bodyContains('999 笔交易'), 'Latest block workload is missing')
  await until(() => bodyContains('块/秒'), 'Publication reset the rolling speed')
  await screenshot('node-workload', 1280, 800)
  await goto('wallet')
  await until(() => bodyContains('打开离线钱包'), 'Offline entry missing')
  assert(await click('打开离线钱包'))
  await until(() => bodyContains('公开地址交接'), 'Handoff instructions missing')
  await screenshot('wallet-entry', 1280, 800)
  await evaluate('Object.assign(window.__testNode,{height:"800000",sync:"synced",stable:799996})')
  await until(() => evaluate('document.querySelector(".side-sync")?.innerText.includes("100%")'), 'Sync stopped refreshing outside node page')
  assert(!await evaluate('window.__testInvocations.some(([cmd])=>["watch_balance","wallet_source_save"].includes(cmd))'))
  await goto('node')
  await until(() => bodyContains('配置区块浏览器'), 'Explorer next step unavailable')
  assert(await click('停止节点'))
  await goto('explorer')
  await until(() => bodyContains('启动并打开浏览器'), 'Missing combined launch')
  const calls = await evaluate('window.__testInvocations.length')
  assert(await click('启动并打开浏览器'))
  await until(() => evaluate(`window.__testInvocations.slice(${calls}).some(([cmd])=>cmd==='launch_embedded_explorer')`), 'Combined launch did not open')
  assert(!await evaluate(`window.__testInvocations.slice(${calls}).some(([cmd])=>cmd==='save_explorer_settings')`))
  await goto('settings')
  await until(() => heading('设置'), 'Settings missing')
  await evaluate('window.__rejectNextLocale = true')
  await openLanguages()
  assert(await evaluate(`(() => {document.querySelector('.topbar button[lang="en-US"]').click();return true})()`))
  await until(() => bodyContains('未能保存语言设置，请重试。'), 'Language write failure was not announced')
  assert(await heading('设置'))
  await switchTo('en-US', 'English', 'section[aria-labelledby="language-settings-title"]')
  await until(() => heading('Settings'), 'Settings did not localize')
  await cdp('Page.reload')
  await until(() => heading('Settings'), 'Native locale did not persist')
  for (const [route, title] of [['overview','Overview'], ['node','Local node'], ['explorer','Block explorer'], ['wallet','Wallet']]) {
    await goto(route)
    await until(() => heading(route === 'overview' ? 'Hacash workspace' : title), `English ${title} missing`)
  }
  await cdp('Page.navigate', {url: `${base}/?browser=1#wallet`})
  await until(() => heading('Wallet'), 'Wallet browser preview missing')
  assert(await click('Add to accounts'))
  await until(() => bodyContains('Enter an address of 26 to 38 Base58 characters.'), 'English address validation missing')
  await switchTo('zh-CN', 'Simplified Chinese')
  assert(await bodyContains('请输入 26 至 38 位 Base58 字符组成的地址。'))
  await switchTo('en-US', 'English')
  // Public addresses encoded from synthetic hash payloads, with no associated private keys.
  const watchSamples = [
    { address: '15V73LBNdoN5zLPUog2DCKTTjj1pu4CH73', label: 'Demo savings' },
    { address: '1BS98nod8VZVBHhTp31T1Hu6PTjAUBD6SR', label: 'Demo deposits' },
  ]
  const watchButtons = () => evaluate(`[...document.querySelectorAll('.wallet-account-list button')].map(button => ({address:button.querySelector('code').textContent, selected:button.getAttribute('aria-pressed')==='true'}))`)
  const selectedAddress = () => evaluate(`document.querySelector('section[aria-labelledby="watch-details-title"] .wallet-details code')?.textContent`)
  const addWatch = async ({ address, label }) => {
    assert(await click('Add watch address'))
    await put('Public address', address)
    await put('Label (optional)', label)
    assert(await click('Add to accounts'))
  }
  for (const sample of watchSamples) {
    await addWatch(sample)
    await until(async () => await selectedAddress() === sample.address, 'New watch address did not become selected')
  }
  assert.equal((await watchButtons()).length, 2)
  await addWatch(watchSamples[0])
  await until(() => bodyContains('This address is already on your watch list.'), 'Duplicate watch address was accepted')
  assert.equal((await watchButtons()).length, 2)
  assert(await click('Cancel'))
  assert(await click(`Demo savings${watchSamples[0].address}`))
  assert.equal(await selectedAddress(), watchSamples[0].address)
  assert(await click('Receive'))
  await until(() => evaluate('!!document.querySelector("canvas")'), 'Receive code was not rendered')
  const code = await evaluate('document.querySelector("canvas").toDataURL()')
  await writeFile(join(output, 'receive.png'), Buffer.from(code.split(',')[1], 'base64'))
  assert(await click('Receive'))
  await screenshot('browser-wallet-watch-accounts', 1024, 700)
  await screenshot('browser-wallet-watch-accounts-narrow', 520, 960)
  await goto('overview')
  await until(() => bodyContains('Watch addresses · 2'), 'Overview account count did not update')
  await goto('wallet')
  await until(async () => await selectedAddress() === watchSamples[0].address, 'Selected account was lost when returning to wallet')
  assert(await click('Remove watch address'))
  assert(await click('Cancel'))
  assert.equal((await watchButtons()).length, 2)
  assert(await click('Remove watch address'))
  assert(await click('Confirm removal'))
  assert.deepEqual(await watchButtons(), [{ address: watchSamples[1].address, selected: true }])
  await cdp('Page.reload')
  await until(() => bodyContains('No watch addresses yet.'), 'Session-only watch list survived reload')

  for (const draft of ['a44ee2819d0c4f0e8b1a2c3d4e5f6071', 'b55ff3920e1d5019c2b3d4e5f6071826']) {
    await goto('/wallet/txcenter?draft=' + draft)
    await until(() => evaluate(`document.querySelector('[aria-labelledby="txcenter-detail-title"]')?.textContent.includes('${draft}')`), 'Linked draft did not open')
  }

  await cdp('Page.navigate', {url: `${base}/?browser=1&mode=offline`})
  await until(() => heading('Offline wallet'), 'English offline UI missing')
  assert.equal(await evaluate('document.title'), 'Hacash Desktop · Offline Wallet')
  assert.equal(await evaluate('typeof window.__TAURI_INTERNALS__'), 'undefined')
  assert(await click('Create random account'))
  assert(await bodyContains('The operation is unavailable.'))
  assert(await click('Import account'))
  assert(await bodyContains('MoneyNex account password, private key, or English recovery phrase'))
  assert(await bodyContains('Wallet unlock password'))
  assert.equal(await evaluate('document.querySelectorAll("input, textarea, [contenteditable]").length'), 0)
  await screenshot('browser-wallet-offline-import', 1024, 700)
  assert(await click('Add watch address'))
  assert(await bodyContains('Record a public address'))
  assert(await click('Encrypted backup'))
  assert(!(await click('Restore backup')))
  assert(!(await click('Export encrypted backup')))
  assert(await click('Public address handoff'))
  assert(!(await click('Export public addresses')))
  assert(await click('Accounts'))
  assert(!(await click('Lock wallet')))
  await screenshot('browser-offline-english', 520, 960)
  await switchTo('zh-CN', 'Simplified Chinese')
  await until(() => heading('离线钱包'), 'Chinese offline UI missing')
  assert.equal(await evaluate('document.title'), 'Hacash 桌面 · 离线钱包')
  assert.equal(await evaluate('typeof window.__TAURI_INTERNALS__'), 'undefined')
  assert(await click('导入账户'))
  assert(await bodyContains('账户密码、私钥或助记词'))
  assert(await bodyContains('钱包解锁密码'))
  await screenshot('browser-wallet-offline-import-zh', 1024, 700)
  await cdp('Page.navigate', {url: `${base}/?browser=1&mode=offline&lang=en-US`})
  await until(async () => await evaluate("location.search.includes('lang=en-US')") && heading('离线钱包'),
    'Offline preference did not override the desktop language')
  assert.equal(await evaluate('typeof window.__TAURI_INTERNALS__'), 'undefined')
  await screenshot('browser-offline-chinese', 520, 960)
  await cdp('Page.navigate', {url: `${base}/?browser=1#settings`})
  await until(() => heading('Settings'), 'Browser preview settings missing')
  await switchTo('zh-CN', 'Simplified Chinese')
  await cdp('Page.reload')
  await until(() => heading('设置'), 'Browser preview locale did not persist')
  assert([...assets].every(path => path === '/favicon.ico' || path === '/index.html' || path.startsWith('/assets/')))
  console.log(JSON.stringify({ modeChoices: 4, locales: 2, persist: true, launch: true, switchDuringScan: true, walletAccounts: 2, offlineIPC: 0, screenshots: output }))
} finally {
  socket?.close()
  browser.kill('SIGTERM')
  server.closeAllConnections()
  server.close()
}
