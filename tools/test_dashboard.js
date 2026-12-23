// Run with Node.js; exercises the embedded dashboard without a device or browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const page = fs.readFileSync(path.join(__dirname, '../src/page.h'), 'utf8');
const script = page.match(/<script>([\s\S]*?)<\/script>/)[1];
const ids = [...page.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
assert.equal(new Set(ids).size, ids.length, 'dashboard IDs must be unique');
for (const [, target] of page.matchAll(/href="#([^"]+)"/g)) assert(ids.includes(target), `missing navigation target ${target}`);

class Element {
  constructor() {
    this.textContent = ''; this.innerHTML = ''; this.value = ''; this.disabled = false;
    this.style = {}; this.attributes = {}; this.listeners = {}; this.open = false;
    this.classes = new Set();
    this.classList = {
      add: name => this.classes.add(name), remove: name => this.classes.delete(name),
      toggle: (name, force) => force ? this.classes.add(name) : this.classes.delete(name)
    };
  }
  addEventListener(name, callback) { this.listeners[name] = callback; }
  setAttribute(name, value) { this.attributes[name] = value; }
  removeAttribute(name) { delete this.attributes[name]; }
  querySelector() { return this.fill || (this.fill = new Element()); }
  contains(element) { return !!element && element.parent === this; }
}
const elements = Object.fromEntries(ids.map(id => [id, new Element()]));
const document = { activeElement: null, getElementById: id => elements[id], querySelectorAll: () => [] };
let stats = {
  ip: '192.168.1.30', blocked: 2, allowed: 8, domains: 100, blocking: true,
  rssi: -60, heap: 40000, ramTotal: 100000, temp: 42, uptime: '1h',
  dns: '9.9.9.9', dnsSource: 'built-in', firmwareSize: 500000,
  appPartitionSize: 1000000, flashTotal: 4000000, cacheHits: 4,
  custom: ['<img src=x>'], wifiMulti: false, ledAvailable: false, dnsLastSeenSeconds: 10
};
let clients = [
  { ip: '192.168.1.10', mac: 'aa:bb', blocked: 2, allowed: 8, banned: false, lastSeenSeconds: 50 },
  { ip: '192.168.1.11', mac: 'cc:dd', blocked: 0, allowed: 1, banned: false, lastSeenSeconds: 5 },
  { ip: '192.168.1.12', mac: 'ee:ff', blocked: 0, allowed: 0, banned: true, lastSeenSeconds: null }
];
let clientFailure = false;
let queryLog = { enabled: false, entries: [] }, failure = null;
const calls = [];
const fetch = async (url, options = {}) => {
  calls.push({ url, options });
  if (url === '/clients.json' && clientFailure) throw new Error('offline');
  if (failure && url === failure.url) return { ok: false, status: failure.status, text: async () => 'denied' };
  if (url === '/querylog/control') {
    const action = options.body.get('action');
    if (action === 'enable') queryLog.enabled = true;
    if (action === 'disable') { queryLog.enabled = false; queryLog.entries = []; }
    if (action === 'clear') queryLog.entries = [];
  }
  return { ok: true, json: async () => url === '/stats.json' ? stats : url === '/querylog' ? queryLog : { clients }, text: async () => 'ok' };
};
const context = vm.createContext({ document, fetch, Intl, Number, String, Array, Object, Math, Date,
  AbortController, URLSearchParams, TextEncoder, setTimeout: () => 1, clearTimeout: () => {},
  setInterval: () => {}, confirm: () => true, prompt: () => '', FormData: class { append() {} } });
vm.runInContext(script, context);

async function run() {
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(elements.total.textContent, '10');
  assert.equal(elements.ratio.textContent, '20%');
  assert.equal(elements.blockstate.textContent, 'Blocking active');
  assert.match(elements.domains.innerHTML, /&lt;img src=x&gt;/);
  assert.match(elements.clients.innerHTML, /192\.168\.1\.10/);
  assert.equal(elements.activityState.textContent, 'Receiving requests');
  assert.equal(elements.lastRequest.textContent, '10s ago');
  assert.equal(elements.activeClients.textContent, '2');
  assert(elements.clients.innerHTML.indexOf('192.168.1.11') < elements.clients.innerHTML.indexOf('192.168.1.10'));
  assert.match(elements.clients.innerHTML, /Last DNS request: Not yet seen/);

  stats = { ...stats, dnsLastSeenSeconds: null };
  await vm.runInContext('load()', context);
  assert.equal(elements.activityState.textContent, 'No requests yet');
  assert.match(elements.activityHelp.textContent, /since restart/);
  stats = { ...stats, dnsLastSeenSeconds: 120 };
  await vm.runInContext('load()', context);
  assert.equal(elements.activityState.textContent, 'No recent requests');
  assert.match(elements.activityHelp.textContent, /idle/);
  stats = { ...stats, dnsLastSeenSeconds: undefined };
  await vm.runInContext('load()', context);
  assert.equal(elements.activityState.textContent, 'Unavailable');

  stats = { ...stats, domains: 0, blocking: false, flashTotal: undefined, appPartitionSize: undefined };
  await vm.runInContext('load()', context);
  assert.equal(elements.blockstate.textContent, 'Paused');
  assert.equal(elements.pausebtn.disabled, false, 'resume must remain available without a blocklist');
  assert.equal(elements.flashNote.textContent, 'Capacity unavailable');

  stats = { ...stats, blocking: true };
  await vm.runInContext('load()', context);
  assert.equal(elements.blockstate.textContent, 'No blocklist installed');
  assert.equal(elements.pausebtn.disabled, true);

  stats = { ...stats, blocklistBytes: 0, blocklistUpdatedAt: 0, wallTime: 1750000000 };
  await vm.runInContext('load()', context);
  assert.equal(elements.listHealthState.textContent, 'Missing');
  stats = { ...stats, blocklistBytes: 500, blocklistUpdatedAt: 0 };
  await vm.runInContext('load()', context);
  assert.equal(elements.listHealthState.textContent, 'Age unknown');
  stats = { ...stats, blocklistUpdatedAt: stats.wallTime - 31 * 86400 };
  await vm.runInContext('load()', context);
  assert.equal(elements.listHealthState.textContent, 'Outdated');
  stats = { ...stats, blocklistUpdatedAt: stats.wallTime - 100 };
  await vm.runInContext('load()', context);
  assert.equal(elements.listHealthState.textContent, 'Current');

  assert.equal(elements.queryToggle.disabled, true, 'logging must not be changed before its state is loaded');
  await vm.runInContext('loadQueryLog()', context);
  assert.equal(elements.queryToggle.textContent, 'Enable logging');
  await vm.runInContext("queryAction('enable')", context);
  assert.equal(queryLog.enabled, true);
  assert.equal(elements.queryToggle.textContent, 'Disable and clear');
  queryLog.entries = [{ domain: '<img src=x>', blocked: true, age: 2 }];
  await vm.runInContext('loadQueryLog()', context);
  assert.match(elements.queryList.innerHTML, /&lt;img src=x&gt;/);
  await vm.runInContext("queryAction('clear')", context);
  assert.equal(queryLog.entries.length, 0);
  queryLog.entries.push({ domain: 'example.com', blocked: false, age: 0 });
  await vm.runInContext("queryAction('disable')", context);
  assert.equal(queryLog.enabled, false);
  assert.equal(queryLog.entries.length, 0);
  assert(calls.some(c => c.url === '/querylog/control' && c.options.headers['X-Requested-With'] === 'c3-adblock'));
  failure = { url: '/querylog', status: 401 };
  await vm.runInContext('loadQueryLog()', context);
  assert.match(elements.queryMessage.textContent, /Authentication failed/);
  assert.equal(elements.queryToggle.disabled, true);
  failure = { url: '/querylog/control', status: 403 };
  await vm.runInContext('loadQueryLog()', context);
  await vm.runInContext("queryAction('enable')", context);
  assert.match(elements.queryMessage.textContent, /security check/);
  elements.blockFile.files = [{ size: 1024 }];
  elements.firmwareFile.files = [{ size: 1024 }];
  failure = { url: '/upload', status: 401 };
  await elements.blockForm.listeners.submit({ preventDefault() {} });
  assert.match(elements.blockMessage.textContent, /Authentication failed/);
  failure = { url: '/update', status: 401 };
  await elements.firmwareForm.listeners.submit({ preventDefault() {} });
  assert.match(elements.firmwareMessage.textContent, /Authentication failed/);
  failure = null;

  document.activeElement = { parent: elements.clients };
  elements.clients.innerHTML = 'focused client';
  await vm.runInContext('loadClients()', context);
  assert.equal(elements.clients.innerHTML, 'focused client', 'refresh must preserve keyboard focus');
  document.activeElement = null;
  clientFailure = true;
  await vm.runInContext('loadClients()', context);
  assert.equal(elements.clientError.classes.has('hidden'), false);
  assert.equal(elements.activeClients.textContent, 'Unavailable');
  clientFailure = false;
  await vm.runInContext('loadClients()', context);
  assert.equal(elements.clientError.classes.has('hidden'), true);
  console.log('Dashboard regression checks passed.');
}
run().catch(error => { console.error(error); process.exitCode = 1; });