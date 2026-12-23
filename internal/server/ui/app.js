// linkweaver panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { topoMap, faceplate, rootStrip, legend } from './charts.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');

const state = {
  token: '',
  meta: null,
  captures: [],
  cid: sessionStorage.getItem('linkweaver.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  devUI: { q: '', role: '' },
  linkUI: { show: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

function setCount(id, text, cls) {
  const el = $(`#n-${id}`);
  if (!el) return;
  el.textContent = text;
  el.className = cls || '';
}

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  const v = state.view;
  setCount('devices', num(v.devices.length));
  setCount('links', num(v.links.length));
  setCount('segments', num(v.segments.length));
  setCount('findings', num(v.findings.length), v.summary.bad ? 'bad' : '');
  return v;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun, many) => `${num(n)} ${n === 1 ? noun : many || noun + 's'}`;
const zero = (iso) => !iso || iso.startsWith('0001');
const clock = (iso) => (zero(iso) ? '–' : new Date(iso).toISOString().slice(11, 19));
const mono = (t) => h('span', { class: 'mono' }, t);
const dash = (v) => (v || v === 0 ? v : h('span', { class: 'muted' }, '–'));
const speed = (m) => (!m ? '' : m >= 1000 ? `${m / 1000}G` : `${m}M`);

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  if (sec < 60) return `${sec.toFixed(1)} s`;
  sec = Math.round(sec);
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

function show(...kids) {
  page.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('header', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', {}, right) : null);
}

const back = (href, text) => h('a', { class: 'back', href }, '← ', text);

function noCapture() {
  show(head('No capture yet', 'Load one on the captures page, or start linkweaver with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };
const level = (lv) => h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');
const rank = (lv) => ({ bad: 3, warn: 2, info: 1 })[lv] || 0;

const deviceHref = (id) => `#/device/${encodeURIComponent(id)}`;
const linkHref = (id) => `#/links?id=${encodeURIComponent(id)}`;
const deviceLink = (id, text) => h('a', { href: deviceHref(id) }, text || id);

function chips(list, cls, limit, link) {
  const items = (list || []).slice(0, limit || 99);
  const more = (list || []).length - items.length;
  return h('span', { class: 'chips' }, items.map((x) => (link ? h('a', { class: `chip ${cls || ''}`, href: link(x) }, x) : h('span', { class: `chip ${cls || ''}` }, x))),
    more > 0 ? h('span', { class: 'chip' }, `+${more}`) : null);
}

function table(cols, rows) {
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'Nothing here.')))));
}

const td = (content, cls) => h('td', { class: cls || '' }, content);

function kv(list) {
  return h('dl', { class: 'kv' }, list.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function stats(list) {
  return h('dl', { class: 'stats' }, list.filter(Boolean).map(([k, v, cls, long]) => h('div', { class: cls || '' }, h('dt', {}, k), h('dd', { class: long ? 'long' : '' }, v))));
}

function seg(options, on, set) {
  return h('div', { class: 'seg', role: 'group' }, options.map(([k, label]) => h('button', { 'aria-pressed': String(on === k), onclick: () => set(k) }, label)));
}

function search(value, placeholder, set) {
  const input = h('input', { type: 'search', value, placeholder, 'aria-label': placeholder });
  input.addEventListener('input', () => set(input.value));
  return input;
}

const plate = (title, right, ...kids) => h('div', { class: 'plate' }, title ? h('div', { class: 'plate-head' }, h('h2', {}, title), right || null) : null, kids);

function subjectOf(f) {
  switch (f.kind) {
    case 'device': return deviceLink(f.ref, f.subject);
    case 'port': return h('a', { href: deviceHref(f.ref) }, f.subject);
    case 'link': return h('a', { href: linkHref(f.ref) }, f.subject);
    case 'segment': return h('a', { href: '#/segments' }, f.subject);
    case 'tree': return h('a', { href: '#/tree' }, f.subject);
    default: return mono(f.subject);
  }
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'No findings.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), ' · ', subjectOf(f), h('div', { class: 'muted small' }, f.detail)))));
}

const VERDICT = { bad: 'The wrong box can reshape or split this network', warn: 'Needs attention', info: 'Nothing out of place', '': 'Nothing out of place' };

function worstOf(sm) {
  if (sm.bad) return 'bad';
  if (sm.warn) return 'warn';
  return sm.info ? 'info' : '';
}

const ROLE = { switch: 'switch', router: 'router', ap: 'access point', phone: 'phone', host: 'host', device: 'device' };

// --- the map ----------------------------------------------------------------------
function mapOf(v) {
  const tree = v.trees[0];
  const named = new Set((tree ? tree.bridges : []).map((b) => b.root_device).filter(Boolean));
  const nodes = v.devices.map((d) => ({
    id: d.id,
    label: d.id,
    sub: d.role === 'switch' ? (d.bridge ? `prio ${d.priority}${d.root ? ' · root' : ''}` : 'switch') : ROLE[d.role],
    small: d.role !== 'switch' && d.role !== 'router',
    root: d.root,
    rootish: d.root || named.has(d.id),
    top: d.role === 'switch' && d.bridge && d.priority < 32768,
    level: d.level,
    href: deviceHref(d.id),
    tip: `${d.id} · ${ROLE[d.role]}${d.platform ? ' · ' + d.platform : ''}${d.bridge ? ' · bridge ' + d.bridge : ''}`,
  }));
  const edges = v.links.map((l) => ({
    a: l.a.device, b: l.b.device, pa: l.a.port, pb: l.b.port, blocked: l.blocked, level: l.level,
    href: linkHref(l.id), note: (l.mismatch || []).join(', '),
  }));
  for (const sg of v.segments.filter((x) => x.kind === 'shared')) {
    const id = 'hub:' + sg.key;
    nodes.push({ id, hub: true, label: sg.label, tip: `${sg.label}: ${sg.devices.join(', ')} on one segment` });
    for (const d of sg.devices) edges.push({ a: id, b: d, shared: true, level: sg.level });
  }
  return { nodes, edges };
}

function mapPlate(v) {
  const { nodes, edges } = mapOf(v);
  if (!nodes.length) return plate('Topology', null, h('p', { class: 'muted' }, 'No device advertised itself or sent BPDUs in this capture.'));
  return plate('Topology', h('span', { class: 'muted small' }, 'rows follow the forwarding paths down from the root'),
    h('div', { class: 'map-wrap' }, topoMap(nodes, edges)),
    legend([['box-root', 'root bridge'], ['box-', 'device'], ['line-', 'forwarding link'], ['line-blocked', 'blocked by spanning tree'], ['line-bad', 'link with a finding']]));
}

// spans turns a tree's root moves into who was root from when to when.
function spans(v, tree) {
  const sm = v.summary;
  const name = (id, dev) => dev || id;
  const out = [];
  let from = sm.start;
  let root = tree.moves.length ? tree.moves[0].from : tree.root;
  let label = tree.moves.length ? name(tree.moves[0].from, tree.moves[0].from_device) : name(tree.root, tree.root_device);
  for (const m of tree.moves) {
    out.push({ from, to: m.time, label, steady: root === tree.root });
    from = m.time;
    root = m.to;
    label = name(m.to, m.to_device);
  }
  out.push({ from, to: sm.end, label, steady: root === tree.root });
  return out;
}

// --- Overview --------------------------------------------------------------------
async function overviewPage() {
  setNav('overview');
  const v = await view();
  if (!v) return noCapture();
  const sm = v.summary;
  const w = worstOf(sm);
  const tree = v.trees[0];
  show(
    head(v.info.name, `${fmtSecs(sm.duration)} from ${clock(sm.start)} · ${plural(sm.frames, 'frame')}: ${num(sm.lldp)} LLDP, ${num(sm.cdp)} CDP, ${plural(sm.bpdus, 'BPDU')}${v.info.live ? ' · live' : ''}`),
    h('div', { class: `verdict v-${w || 'none'}` },
      h('span', { class: 'mark' }),
      h('strong', {}, VERDICT[w]),
      h('span', { class: 'muted' }, [sm.bad ? plural(sm.bad, 'serious finding') : null, sm.warn ? plural(sm.warn, 'warning') : null, sm.info ? plural(sm.info, 'note') : null].filter(Boolean).join(' · ') || 'no findings'),
      h('a', { href: '#/findings' }, 'Findings →')),
    stats([
      ['Devices', num(sm.devices)],
      ['Switches', num(sm.switches)],
      ['Links', num(sm.links)],
      ['Blocked', num(sm.blocked)],
      ['Segments', num(sm.segments)],
      ['Root', sm.root_device || sm.root || '–', '', true],
      ['Root moved', num(sm.root_moves), sm.root_moves ? 'warn' : ''],
      ['Changes', num(sm.changes), sm.changes ? 'warn' : ''],
    ]),
    mapPlate(v),
    h('div', { class: 'grid-side' },
      tree ? plate('Root over time', h('a', { href: '#/tree', class: 'small' }, 'Spanning tree →'), rootStrip(v.activity, spans(v, tree))) : plate('Spanning tree', null, h('p', { class: 'muted' }, 'No BPDUs in this capture.')),
      plate('Worst findings', h('a', { href: '#/findings', class: 'small' }, 'All →'), findingList(v.findings.slice(0, 4)))));
}

// --- Devices ---------------------------------------------------------------------
async function devicesPage(query) {
  setNav('devices');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.devUI;
  const q = new URLSearchParams(query || '');
  if (q.has('role')) ui.role = q.get('role');
  const counts = {};
  for (const d of v.devices) counts[d.role] = (counts[d.role] || 0) + 1;
  const needle = ui.q.toLowerCase();
  const list = v.devices.filter((d) => (!ui.role || d.role === ui.role || (ui.role === 'other' && d.role !== 'switch' && d.role !== 'router'))
    && (!needle || [d.id, d.name, d.platform, d.software, d.chassis, ...(d.mgmt || [])].some((x) => (x || '').toLowerCase().includes(needle))));
  const rows = list.map((d) => h('tr', { class: d.level ? `row-${d.level}` : '' },
    td([deviceLink(d.id), d.root ? h('span', { class: 'tag solid' }, 'root') : null]),
    td(ROLE[d.role]),
    td([dash(d.platform), d.software ? h('div', { class: 'muted small' }, d.software) : null]),
    td(num(d.ports), 'num'),
    td(chips(d.neighbors, '', 4, deviceHref)),
    td(d.bridge ? mono(d.bridge) : dash('')),
    td(chips(d.protocols, 'mono')),
    td(level(d.level))));
  show(head('Devices', 'Every box that advertised itself with LLDP or CDP, or sent BPDUs. A box heard on several segments, or with several protocols, is one device.'),
    h('div', { class: 'toolbar' },
      seg([['', `All ${num(v.devices.length)}`], ['switch', `Switches ${num(counts.switch)}`], ['router', `Routers ${num(counts.router)}`], ['other', 'Others']], ui.role, (k) => { ui.role = k; devicesPage(); }),
      search(ui.q, 'Name, platform, address', (x) => { ui.q = x; clearTimeout(state.devT); state.devT = setTimeout(() => devicesPage(), 160); })),
    table([{ label: 'Device' }, { label: 'Role' }, { label: 'Platform' }, { label: 'Ports', num: true }, { label: 'Neighbors' }, { label: 'Bridge' }, { label: 'Protocols' }, { label: 'Worst' }], rows));
  const input = page.querySelector('input[type="search"]');
  if (input && ui.q) { input.focus(); input.setSelectionRange(ui.q.length, ui.q.length); }
}

async function devicePage(id) {
  setNav('devices');
  const v = await view();
  if (!v) return noCapture();
  const c = current();
  const d = await api(`/api/captures/${c.id}/device?id=${encodeURIComponent(id)}`);
  const roles = new Map(v.devices.map((x) => [x.id, x.role]));
  const ports = d.port_list.map((p) => {
    const nb = p.neighbors || [];
    const kind = nb.some((e) => roles.get(e.device) === 'switch') ? 'sw' : nb.length ? 'dev' : '';
    const stp = (p.protocols || []).some((x) => ['stp', 'rstp', 'mstp', 'pvst'].includes(x));
    return {
      name: p.name, kind, level: p.level, blocked: p.role === 'alternate', stp,
      href: nb.length ? deviceHref(nb[0].device) : null,
      tip: `${p.name}${nb.length ? ' → ' + nb.map((e) => `${e.device} ${e.port}`).join(', ') : ''}${p.role ? ' · ' + p.role : ''}${p.edge ? ' · edge' : ''}`,
    };
  });
  const portRows = d.port_list.map((p) => h('tr', { class: p.level ? `row-${p.level}` : '' },
    td([mono(p.name), p.alt ? h('div', { class: 'muted small' }, p.alt) : null, p.desc ? h('div', { class: 'muted small' }, p.desc) : null]),
    td(p.segments.join(', ')),
    td(p.neighbors.length ? h('span', { class: 'chips' }, p.neighbors.map((e) => h('a', { class: 'chip', href: deviceHref(e.device) }, `${e.device} ${e.port}`))) : dash('')),
    td(p.native ? String(p.native) : dash(''), 'num'),
    td(dash(p.duplex)),
    td(dash(speed(p.speed))),
    td(p.max_frame ? num(p.max_frame) : dash(''), 'num'),
    td([p.role ? h('span', {}, p.role) : dash(''), p.inferred ? h('span', { class: 'muted small' }, ' inferred') : null, p.edge ? h('span', { class: 'tag' }, 'edge') : null]),
    td(level(p.level))));
  const trees = d.trees.map((t) => {
    const b = t.bridges[0];
    return plate(`In the ${t.label}`, null,
      kv([
        ['Bridge ID', b.id ? mono(b.id) : dash('')],
        ['Root it names', b.root_device ? deviceLink(b.root_device) : b.root ? mono(b.root) : dash('')],
        ['Cost to root', num(b.cost)],
        ['Versions', chips(b.versions, 'mono')],
        ['Sends BPDUs on', b.ports.length ? chips(b.ports, 'mono') : 'no port heard'],
        ['BPDUs', num(b.bpdus)],
        ['Topology changes', num(b.tcs)],
        ['Changed root', plural(b.root_changes, 'time')],
      ]),
      t.changes.length ? h('details', {}, h('summary', {}, `Root changes ${num(t.changes.length)}`),
        h('ul', { class: 'plain small' }, t.changes.map((x) => h('li', {}, mono(clock(x.time)), ' → ', x.to_device ? deviceLink(x.to_device) : mono(x.to))))) : null);
  });
  show(back('#/devices', 'Devices'),
    head(d.id, `${ROLE[d.role]}${d.platform ? ' · ' + d.platform : ''} · ${plural(d.port_list.length, 'port')} heard on ${plural(new Set(d.port_list.flatMap((p) => p.segments)).size, 'segment')}`,
      level(d.level)),
    h('div', { class: 'grid-side' },
      plate('What it says about itself', null, kv([
        ['Name', dash(d.name)],
        ['Role', [ROLE[d.role], ' ', chips(d.caps, '')]],
        ['Platform', dash(d.platform)],
        ['Software', dash(d.software)],
        ['Chassis', d.chassis ? mono(d.chassis) : dash('')],
        ['Management', d.mgmt.length ? chips(d.mgmt, 'mono') : dash('')],
        ['Protocols', chips(d.protocols, 'mono')],
        ['Bridge', d.bridge ? [mono(d.bridge), d.root ? h('span', { class: 'tag solid' }, 'root') : null] : dash('')],
        ['Seen', `${clock(d.first)} to ${clock(d.last)}`],
      ])),
      trees.length ? h('div', {}, trees) : plate('Spanning tree', null, h('p', { class: 'muted' }, 'Sent no BPDUs.'))),
    h('section', {},
      plate('Front panel', h('span', { class: 'muted small' }, 'black: a switch beyond · grey: another device · white: nothing advertised · hatched: blocked · light: sends BPDUs'),
        faceplate(d.id, ports))),
    h('section', {}, h('h2', {}, 'Ports'),
      table([{ label: 'Port' }, { label: 'Segment' }, { label: 'Neighbors' }, { label: 'Native', num: true }, { label: 'Duplex' }, { label: 'Speed' }, { label: 'Max frame', num: true }, { label: 'STP role' }, { label: 'Worst' }], portRows)),
    h('section', {}, h('h2', {}, 'Findings'), plate(null, null, findingList(d.findings))));
}

// --- Links -------------------------------------------------------------------------
async function linksPage(query) {
  setNav('links');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.linkUI;
  const q = new URLSearchParams(query || '');
  const pickID = q.get('id') || '';
  const list = v.links.filter((l) => !ui.show || (ui.show === 'mismatch' && l.mismatch.length) || (ui.show === 'blocked' && l.blocked));
  const rows = list.map((l) => h('tr', { class: `${l.level ? `row-${l.level}` : ''}`, id: `link-${l.id}` },
    td([mono(l.id), l.id === pickID ? h('span', { class: 'tag solid' }, 'here') : null]),
    td([deviceLink(l.a.device), ' ', mono(l.a.port)]),
    td([deviceLink(l.b.device), ' ', mono(l.b.port)]),
    td(l.segment),
    td(dash(speed(l.speed))),
    td(chips(l.protocols, 'mono')),
    td(l.mismatch.length ? chips(l.mismatch, l.level || 'warn') : dash('')),
    td(l.blocked ? [deviceLink(l.blocked), h('span', { class: 'muted small' }, ' blocks')] : dash('')),
    td(level(l.level))));
  const mism = v.links.filter((l) => l.mismatch.length).length;
  const blocked = v.links.filter((l) => l.blocked).length;
  show(head('Links', 'Two devices heard on one segment are linked, port to port. The spanning tree blocks some links to stay loop free; the ends must agree on the native VLAN, duplex and frame size.'),
    h('div', { class: 'toolbar' }, seg([['', `All ${num(v.links.length)}`], ['mismatch', `Ends disagree ${num(mism)}`], ['blocked', `Blocked ${num(blocked)}`]], ui.show, (k) => { ui.show = k; linksPage(); })),
    table([{ label: 'Link' }, { label: 'End A' }, { label: 'End B' }, { label: 'Segment' }, { label: 'Speed' }, { label: 'Protocols' }, { label: 'Ends disagree on' }, { label: 'Blocked at' }, { label: 'Worst' }], rows));
  if (pickID) {
    const row = document.getElementById(`link-${pickID}`);
    if (row) row.scrollIntoView({ block: 'center' });
  }
}

// --- Spanning tree ------------------------------------------------------------------
async function treePage() {
  setNav('tree');
  const v = await view();
  if (!v) return noCapture();
  if (!v.trees.length) {
    return show(head('Spanning tree', 'No BPDUs in this capture: either no switch runs spanning tree on these segments, or the capture filter left them out.'));
  }
  const parts = v.trees.map((t, i) => {
    const rows = t.bridges.map((b) => h('tr', { class: b.level ? `row-${b.level}` : '' },
      td([b.id ? mono(b.id) : dash(''), b.is_root ? h('span', { class: 'tag solid' }, 'root') : null]),
      td(deviceLink(b.device)),
      td(b.root_device ? deviceLink(b.root_device) : b.root ? mono(b.root) : dash('')),
      td(num(b.cost), 'num'),
      td(chips(b.versions, 'mono')),
      td(b.ports.length ? chips(b.ports, 'mono', 4) : dash('')),
      td(num(b.bpdus), 'num'),
      td(b.tcs ? h('span', { class: 'warn-text' }, num(b.tcs)) : '0', 'num'),
      td(b.root_changes ? h('span', { class: 'warn-text' }, num(b.root_changes)) : '0', 'num')));
    return h('section', {},
      h('div', { class: 'grid-side' },
        plate(t.label, null,
          kv([
            ['Root', t.root_device ? [deviceLink(t.root_device), ' ', mono(t.root)] : t.root ? mono(t.root) : dash('')],
            ['Root priority', t.root ? num(t.root_priority) : dash('')],
            ['Versions', chips(t.versions, 'mono')],
            ['Root moved', t.moves.length ? h('span', { class: 'warn-text' }, plural(t.moves.length, 'time')) : 'never'],
          ]),
          i === 0 ? h('div', {}, h('h3', {}, 'Root over time'), rootStrip(v.activity, spans(v, t))) : null),
        plate('Root moves', null, t.moves.length
          ? h('ul', { class: 'plain' }, t.moves.map((m) => h('li', {}, mono(clock(m.time)), ' → ', m.to_device ? deviceLink(m.to_device) : mono(m.to), h('span', { class: 'muted small' }, ` first named by ${m.device}`))))
          : h('p', { class: 'muted' }, 'The root did not move.'))),
      h('h2', {}, 'Bridges'),
      table([{ label: 'Bridge ID' }, { label: 'Device' }, { label: 'Root it names' }, { label: 'Cost', num: true }, { label: 'Versions' }, { label: 'Sends on' },
        { label: 'BPDUs', num: true }, { label: 'Changes', num: true }, { label: 'Root changes', num: true }], rows));
  });
  show(head('Spanning tree', 'What the BPDUs say: the root every bridge names, its cost to it, the ports it sends on, and every time the root moved. Ports that only listen are not heard, so roles on the device pages are inferred.'), parts);
}

// --- Segments -------------------------------------------------------------------
const KIND = { link: 'two devices: a link', stub: 'one device: a host port', shared: 'three or more: a hub', quiet: 'nothing advertised' };

async function segmentsPage() {
  setNav('segments');
  const v = await view();
  if (!v) return noCapture();
  const rows = v.segments.map((x) => h('tr', { class: x.level ? `row-${x.level}` : '' },
    td(mono(x.label)),
    td([h('span', { class: `tag ${x.kind === 'shared' ? 'warn' : ''}` }, x.kind), h('div', { class: 'muted small' }, KIND[x.kind])]),
    td(x.devices.length ? chips(x.devices, '', 6, deviceHref) : dash('')),
    td(chips(x.protocols, 'mono')),
    td(num(x.frames), 'num'),
    td(mono(`${clock(x.first)}–${clock(x.last)}`)),
    td(level(x.level))));
  show(head('Segments', 'Each capture file, or each interface of a pcapng file, is one point on the network. What was heard there decides whether it is a link, a host port or a shared wire.'),
    table([{ label: 'Segment' }, { label: 'Kind' }, { label: 'Devices' }, { label: 'Protocols' }, { label: 'Frames', num: true }, { label: 'Heard' }, { label: 'Worst' }], rows));
}

// --- Findings -------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title), h('span', { class: 'fsub' }, f.subject),
        h('span', { class: 'fcount' }, `×${num(f.count)}`), h('span', { class: 'fwhen mono' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, h('span', { class: 'muted' }, `${f.kind} `), subjectOf(f)), h('p', {}, f.detail),
        f.devices && f.devices.length ? h('p', {}, h('span', { class: 'muted' }, 'Devices: '), chips(f.devices, '', 8, deviceHref)) : null,
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code}${zero(f.first) ? '' : ` · first ${clock(f.first)}, last ${clock(f.last)}`}`)) : null);
  });
  show(head('Findings', 'Rogue roots, bridges on host ports and VLANs leaking across links first, then what makes the tree unstable or the links unreliable, then what is worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, seg([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]],
      ui.level, (k) => { ui.level = k; findingsPage(); })),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy -------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

const fixPolicy = (p) => ({ ...p, roots: p.roots || [], devices: p.devices || [], edges: (p.edges || []).map((e) => ({ ...e, ports: e.ports || [] })) });

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const p = pv.policy ? fixPolicy(pv.policy) : null;
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    h('div', { class: 'grid-2' },
      plate(null, null, kv([
        ['Root bridges', p.roots.length ? chips(p.roots, 'mono') : 'any bridge'],
        ['Devices', p.devices.length ? chips(p.devices, 'mono') : 'any device'],
        ['Spanning tree', p.version || 'any version, but not mixed'],
        ['Most changes a minute', String(p.max_changes || 4)],
      ])),
      plate('Edge ports', null, p.edges.length
        ? table([{ label: 'Device' }, { label: 'Ports facing hosts' }], p.edges.map((e) => h('tr', {}, td(mono(e.device)), td(chips(e.ports, 'mono')))))
        : h('p', { class: 'muted' }, 'None: no port is watched for bridges.'))))
    : h('section', {}, h('h2', {}, 'No policy'), plate(null, null, h('p', { class: 'muted' }, 'Without a policy linkweaver cannot tell which root is wrong, which device does not belong or which ports face hosts. It still flags mismatched links, a moving root, churn, mixed versions, shared segments and lost neighbors. Start it with -policy, or draft one below.')));

  const area = h('textarea', { rows: 8, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'root core-1 core-2\ndevice core-* acc-* rtr-*\nedge acc-1 Gi0/*\nstp-version rstp\nmax-changes 4' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const showResult = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    const rp = r.ok ? fixPolicy(r.policy) : null;
    out.textContent = r.ok ? `Reads fine: ${plural(rp.roots.length, 'root')}, ${plural(rp.devices.length, 'device pattern')}, ${plural(rp.edges.length, 'edge line')}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    showResult();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  showResult();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'plate-head' }, h('h2', {}, `Drafted from ${c.name}`),
      h('div', { class: 'actions' }, copy, h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
    h('pre', { class: 'code-block' }, d.text),
    (d.skipped || []).length ? h('details', {}, h('summary', {}, `Left out or worth a look: ${num(d.skipped.length)}`),
      h('ul', { class: 'plain' }, d.skipped.map((x) => h('li', {}, mono(x.what), h('span', { class: 'muted' }, ` · ${x.why}`))))) : null);
  }
  show(head('Policy', 'The bridges allowed to be root, the devices that belong, the ports that face hosts, the spanning tree version and how often the topology may change.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures --------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng here'),
    h('span', { class: 'muted' }, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. The file is read in memory; nothing leaves this machine and nothing is sent to the network.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/overview';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/overview', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'ok-text' }, 'live') : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  show(head('Captures', 'Files this panel has read. Frames that cannot be decoded are counted and skipped. Reports carry the summary, the devices, the links and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  show(head('About', `linkweaver ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'linkweaver reads LLDP, CDP and spanning tree BPDUs out of packet captures and draws the switched network they describe. It never sends a frame and never talks to a switch.'),
      h('h2', {}, 'Segments and devices'),
      h('p', {}, 'Each capture file, or each interface of a pcapng file, is one segment. Every source heard on a segment is a speaker; speakers with the same chassis, bridge address or name are one device. Two devices on a segment make a link, one makes a host port, three or more a shared wire.'),
      h('h2', {}, 'The map'),
      h('p', {}, 'The root bridge and its low-priority neighbours form the top row; every other device hangs under the device it is reached from over a forwarding link. A dashed link is blocked by the spanning tree, with a cross at the end that blocks. A diamond is a segment where three or more devices spoke.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names the bridges allowed to be root, the devices that belong, the edge ports where no other bridge should be heard, the spanning tree version and how many topology changes a minute are normal. ', h('code', {}, 'linkweaver learn'), ' drafts one from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), c.policy ? h('span', { class: 'code' }, 'policy') : null, h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A capture shows how a network is built. linkweaver keeps everything in this process and listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -----------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('linkweaver.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  show(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('linkweaver.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.dock a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  const [path, query] = (location.hash || '#/overview').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'devices': await devicesPage(keep ? '' : query); break;
      case 'device': await devicePage(arg); break;
      case 'links': await linksPage(keep ? '' : query); break;
      case 'tree': await treePage(); break;
      case 'segments': await segmentsPage(); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await overviewPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else show(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('linkweaver.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('linkweaver.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    show(head('Cannot reach linkweaver', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
