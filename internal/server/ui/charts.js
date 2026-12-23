// Charts for the linkweaver panel, drawn as SVG with classes only: the
// page's Content Security Policy allows no inline style.
const NS = 'http://www.w3.org/2000/svg';
let uid = 0;

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const title = (t) => s('title', {}, t);
const clip = (t, n) => (t.length > n ? t.slice(0, n - 1) + '…' : t);

function hatch(id) {
  return s('pattern', { id, width: 5, height: 5, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' },
    s('rect', { width: 5, height: 5, fill: '#ffffff' }), s('line', { x1: 0, y1: 0, x2: 0, y2: 5, class: 'hatch-line' }));
}

// topoMap draws devices in rows. The root and the bridges next to it with a
// low priority form the top row; every other device sits one row below the
// device it is reached from over a forwarding link. Blocked links are
// dashed with a cross at the blocked end, links with a finding take its
// colour, and segments where three or more devices spoke become a small hub.
export function topoMap(nodes, edges, opts) {
  const o = opts || {};
  const byId = new Map(nodes.map((n) => [n.id, { ...n, adj: [] }]));
  for (const e of edges) {
    const a = byId.get(e.a);
    const b = byId.get(e.b);
    if (!a || !b) continue;
    a.adj.push({ to: e.b, e });
    b.adj.push({ to: e.a, e });
  }
  // Components, each laid out from its own top row.
  const level = new Map();
  const comps = [];
  const seen = new Set();
  const order = [...byId.values()].sort((x, y) => (y.rootish ? 1 : 0) - (x.rootish ? 1 : 0) || (y.top ? 1 : 0) - (x.top ? 1 : 0) || y.adj.length - x.adj.length);
  for (const start of order) {
    if (seen.has(start.id)) continue;
    const comp = [];
    const top = [start.id];
    for (const { to } of start.adj) {
      const n = byId.get(to);
      if (n.top && !top.includes(to)) top.push(to);
    }
    const queue = [];
    for (const id of top) {
      level.set(id, 0);
      seen.add(id);
      comp.push(id);
      queue.push(id);
    }
    const walk = (useBlocked) => {
      while (queue.length) {
        const id = queue.shift();
        for (const { to, e } of byId.get(id).adj) {
          if (seen.has(to) || (e.blocked && !useBlocked)) continue;
          seen.add(to);
          level.set(to, level.get(id) + 1);
          comp.push(to);
          queue.push(to);
        }
      }
    };
    walk(false);
    queue.push(...comp);
    walk(true);
    comps.push(comp);
  }
  // Rows, ordered by where their upper neighbours sit.
  const W = 132;
  const SLOT = 152;
  const ROW = 112;
  const pos = new Map();
  let x0 = 20;
  let maxRows = 0;
  for (const comp of comps) {
    const rows = [];
    for (const id of comp) (rows[level.get(id)] ||= []).push(id);
    maxRows = Math.max(maxRows, rows.length);
    const widest = Math.max(...rows.map((r) => r.length));
    rows.forEach((row, li) => {
      if (li > 0) {
        const bary = (id) => {
          const ups = byId.get(id).adj.filter(({ to }) => level.get(to) === li - 1 && pos.has(to)).map(({ to }) => pos.get(to).x);
          return ups.length ? ups.reduce((a, b) => a + b, 0) / ups.length : 0;
        };
        row.sort((a, b) => bary(a) - bary(b));
      }
      const offset = x0 + ((widest - row.length) * SLOT) / 2;
      row.forEach((id, i) => pos.set(id, { x: offset + i * SLOT + SLOT / 2, y: 34 + li * ROW }));
    });
    x0 += widest * SLOT + 40;
  }
  const width = Math.max(x0, 760);
  const height = maxRows * ROW - 40;
  const hid = `hatch-${++uid}`;
  const svg = s('svg', { class: 'chart map', viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': 'Topology' }, s('defs', {}, hatch(hid)));

  const size = (n) => (n.small ? { w: 106, h: 32 } : n.hub ? { w: 14, h: 14 } : { w: W, h: 40 });
  // Attachment points spread along a node's top and bottom edges.
  const attach = new Map();
  const slots = (id, side, other) => {
    const k = id + side;
    if (!attach.has(k)) attach.set(k, []);
    attach.get(k).push(other);
  };
  const plan = edges.filter((e) => pos.has(e.a) && pos.has(e.b)).map((e) => {
    let [up, down] = [e.a, e.b];
    if (pos.get(up).y > pos.get(down).y || (pos.get(up).y === pos.get(down).y && pos.get(up).x > pos.get(down).x)) [up, down] = [down, up];
    const flat = pos.get(up).y === pos.get(down).y;
    if (!flat) {
      slots(up, 'b', down);
      slots(down, 't', up);
    }
    return { e, up, down, flat };
  });
  const point = (id, side, other) => {
    const p = pos.get(id);
    const n = byId.get(id);
    const { w, h } = size(n);
    const list = (attach.get(id + side) || []).slice().sort((a, b) => pos.get(a).x - pos.get(b).x);
    const i = list.indexOf(other);
    const x = n.hub ? p.x : p.x - w / 2 + ((i + 1) * w) / (list.length + 1);
    return { x, y: side === 'b' ? p.y + h / 2 : p.y - h / 2 };
  };
  const edgeLayer = s('g', {});
  const labelLayer = s('g', {});
  // Boxes taken by port names so far, and the upper names still to place.
  const taken = [];
  const uppers = [];
  const labelBox = (x, y, text, start) => {
    const w = text.length * 5.6;
    return { l: start ? x : x - w, r: start ? x + w : x, t: y - 8, b: y + 3 };
  };
  const free = (q) => taken.every((k) => q.r < k.l || q.l > k.r || q.b < k.t || q.t > k.b);
  for (const { e, up, down, flat } of plan) {
    const cls = `edge ${e.blocked ? 'blocked' : ''} ${e.level || ''} ${e.shared ? 'shared' : ''}`;
    let d;
    let pu;
    let pd;
    if (flat) {
      const a = pos.get(up);
      const b = pos.get(down);
      const wa = size(byId.get(up)).w / 2;
      const wb = size(byId.get(down)).w / 2;
      pu = { x: a.x + wa, y: a.y };
      pd = { x: b.x - wb, y: b.y };
      d = b.x - a.x <= SLOT + 1 ? `M${pu.x} ${pu.y} L${pd.x} ${pd.y}` : `M${a.x} ${a.y - 20} C${a.x} ${a.y - 64}, ${b.x} ${b.y - 64}, ${b.x} ${b.y - 20}`;
      if (b.x - a.x > SLOT + 1) {
        pu = { x: a.x, y: a.y - 20 };
        pd = { x: b.x, y: b.y - 20 };
      }
    } else {
      pu = point(up, 'b', down);
      pd = point(down, 't', up);
      const bend = Math.max(24, (pd.y - pu.y) / 2);
      d = `M${pu.x} ${pu.y} C${pu.x} ${pu.y + bend}, ${pd.x} ${pd.y - bend}, ${pd.x} ${pd.y}`;
    }
    const tip = `${e.a} ${e.pa || ''} — ${e.b} ${e.pb || ''}${e.blocked ? ` · blocked at ${e.blocked}` : ''}${e.note ? ` · ${e.note}` : ''}`;
    const path = s('path', { d, class: cls }, title(tip));
    edgeLayer.append(e.href ? s('a', { href: e.href }, path) : path);
    const portOf = (id) => (id === e.a ? e.pa : e.pb);
    // The lower port name sits at the end of the link; the upper one is
    // placed along the curve once every lower one is down. A link within a
    // row has no room for them; its tooltip names the ports.
    if (!e.shared && !flat) {
      const bend = Math.max(24, (pd.y - pu.y) / 2);
      const at = (t) => {
        const u = 1 - t;
        return {
          x: u * u * u * pu.x + 3 * u * u * t * pu.x + 3 * u * t * t * pd.x + t * t * t * pd.x,
          y: u * u * u * pu.y + 3 * u * u * t * (pu.y + bend) + 3 * u * t * t * (pd.y - bend) + t * t * t * pd.y,
        };
      };
      const pa = portOf(up);
      const pb = portOf(down);
      const right = pd.x >= pu.x;
      if (pa) uppers.push({ at, right, text: clip(pa, 14) });
      if (pb) {
        const x = pd.x + (e.blocked === down ? 8 : 4);
        const text = clip(pb, 14);
        taken.push(labelBox(x, pd.y - 5, text, true));
        labelLayer.append(s('text', { x, y: pd.y - 5, class: 'plabel' }, text));
      }
    }
    if (e.blocked) {
      const at = e.blocked === up ? pu : pd;
      const dy = e.blocked === up ? 9 : -9;
      const cx = at.x;
      const cy = at.y + (flat ? 0 : dy);
      labelLayer.append(s('line', { x1: cx - 4, y1: cy - 4, x2: cx + 4, y2: cy + 4, class: 'cross' }), s('line', { x1: cx - 4, y1: cy + 4, x2: cx + 4, y2: cy - 4, class: 'cross' }));
    }
  }
  // An upper name goes a little way down its curve, on the outer side, or to
  // the nearest place along it where it covers no other name.
  for (const { at, right, text } of uppers) {
    const spots = [0.3, 0.22, 0.38, 0.14, 0.46, 0.54].flatMap((t) => [right, !right].map((start) => {
      const p = at(t);
      return { x: p.x + (start ? 5 : -5), y: p.y, start };
    }));
    const spot = spots.find((q) => free(labelBox(q.x, q.y, text, q.start))) || spots[0];
    taken.push(labelBox(spot.x, spot.y, text, spot.start));
    labelLayer.append(s('text', { x: spot.x, y: spot.y, class: 'plabel', 'text-anchor': spot.start ? 'start' : 'end' }, text));
  }
  const nodeLayer = s('g', {});
  for (const [id, n] of byId) {
    const p = pos.get(id);
    if (!p) continue;
    if (n.hub) {
      nodeLayer.append(s('g', {}, title(n.tip || n.label),
        s('path', { d: `M${p.x} ${p.y - 8} L${p.x + 8} ${p.y} L${p.x} ${p.y + 8} L${p.x - 8} ${p.y} Z`, class: 'hub' }),
        s('text', { x: p.x + 12, y: p.y + 4, class: 'hub-label' }, n.label)));
      continue;
    }
    const { w, h } = size(n);
    const g = s('g', { class: `node ${n.root ? 'root' : ''} ${n.small ? 'small' : ''} ${n.level || ''}` }, title(n.tip || n.label),
      s('rect', { x: p.x - w / 2, y: p.y - h / 2, width: w, height: h, rx: n.small ? h / 2 : 3 }),
      s('text', { x: p.x, y: p.y + (n.small ? 1 : -2), 'text-anchor': 'middle', 'dominant-baseline': 'middle' }, clip(n.label, n.small ? 14 : 17)),
      n.small ? null : s('text', { x: p.x, y: p.y + 12, 'text-anchor': 'middle', class: 'nsub' }, clip(n.sub || '', 22)));
    nodeLayer.append(n.href ? s('a', { href: n.href }, g) : g);
  }
  svg.append(edgeLayer, labelLayer, nodeLayer);
  if (o.onEmpty && !nodes.length) return o.onEmpty();
  return svg;
}

// faceplate draws a switch's front: one socket per port heard, filled
// black when a switch is on the other side, grey for other devices, white
// when nothing advertised there, hatched when the port is blocked, with a
// red or amber edge for a finding. A small light above marks a port that
// sent BPDUs.
export function faceplate(name, ports) {
  const PER = 12;
  const SW = 60;
  const rows = Math.max(1, Math.ceil(ports.length / PER));
  const cols = Math.min(PER, Math.max(ports.length, 4));
  const width = 36 + cols * SW;
  const height = 34 + rows * 66;
  const hid = `hatch-${++uid}`;
  const svg = s('svg', { class: 'chart face', width: Math.round(width * 1.4), viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': `Ports of ${name}` },
    s('defs', {}, hatch(hid)),
    s('rect', { x: 1, y: 1, width: width - 2, height: height - 2, rx: 4, class: 'face-body' }),
    s('text', { x: 14, y: 20, class: 'face-name' }, `${name} · ${ports.length} ports heard`));
  ports.forEach((p, i) => {
    const r = Math.floor(i / PER);
    const c = i % PER;
    const x = 24 + c * SW;
    const y = 34 + r * 66;
    const cls = `port ${p.kind || ''} ${p.level || ''}`;
    const box = s('rect', { x, y: y + 8, width: 34, height: 26, rx: 2, class: cls });
    // The hatch goes on a rect of its own: a class's fill would hide it.
    const hatched = p.blocked ? s('rect', { x: x + 1, y: y + 9, width: 32, height: 24, fill: `url(#${hid})`, class: 'hatch-fill' }) : null;
    const g = s('g', {}, title(p.tip || p.name),
      s('rect', { x: x + 13, y, width: 8, height: 4, class: `port-led ${p.stp ? 'on' : ''}` }),
      box, hatched,
      s('text', { x: x + 17, y: y + 48, 'text-anchor': 'middle', class: 'port-name' }, clip(p.name, 9)));
    svg.append(p.href ? s('a', { href: p.href, class: 'portlink' }, g) : g);
  });
  return svg;
}

// rootStrip shows which bridge was root over the capture as a band, black
// for the root at the end and red for any other, with topology changes as
// amber columns and BPDUs and discovery frames below.
export function rootStrip(activity, spans, opts) {
  const o = opts || {};
  const n = activity.bpdu.length;
  const W = 1000;
  const L = 96;
  const plot = W - L - 12;
  const H = 150;
  const svg = s('svg', { class: 'chart strip', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Root and topology changes over time' });
  if (!n) return svg;
  const t0 = Date.parse(activity.start);
  const t1 = t0 + n * activity.step * 1000;
  const X = (t) => L + ((t - t0) / (t1 - t0)) * plot;
  svg.append(s('text', { x: 0, y: 26, class: 'lane-label' }, 'root'));
  for (const sp of spans) {
    const a = Math.max(t0, Date.parse(sp.from));
    const b = Math.min(t1, Date.parse(sp.to));
    if (b <= a) continue;
    const x = X(a);
    const w = Math.max(1, X(b) - x);
    svg.append(s('rect', { x, y: 12, width: w, height: 22, class: `band ${sp.steady ? '' : 'other'}` }, title(`${sp.label} from ${sp.from.slice(11, 19)}`)));
    if (w > 70) svg.append(s('text', { x: x + 6, y: 27, class: 'band-label' }, clip(sp.label, Math.floor(w / 7))));
  }
  const lane = (y, h, label, values, cls) => {
    const max = Math.max(1, ...values);
    svg.append(s('text', { x: 0, y: y + h - 2, class: 'lane-label' }, label));
    svg.append(s('line', { x1: L, x2: W - 12, y1: y + h, y2: y + h, class: 'axis-line' }));
    const bw = plot / n;
    values.forEach((v, i) => {
      if (!v) return;
      const bh = Math.max(1.5, (v / max) * h);
      svg.append(s('rect', { x: L + i * bw + 0.5, y: y + h - bh, width: Math.max(1, bw - 1), height: bh, class: cls }, title(`${v} ${label}`)));
    });
  };
  lane(44, 28, 'changes', activity.tc, 'tick-tc');
  lane(80, 22, 'BPDUs', activity.bpdu, 'col-bpdu');
  lane(110, 16, 'LLDP, CDP', activity.lldp.map((v, i) => v + activity.cdp[i]), 'col-disc');
  const fmt = (t) => new Date(t).toISOString().slice(11, 16);
  for (let i = 0; i <= 4; i++) {
    const t = t0 + ((t1 - t0) * i) / 4;
    svg.append(s('text', { x: X(t), y: H - 2, class: 'axis', 'text-anchor': i === 0 ? 'start' : i === 4 ? 'end' : 'middle' }, fmt(t)));
  }
  if (o.label) svg.setAttribute('aria-label', o.label);
  return svg;
}

// legend is a row of small keys for the map.
export function legend(items) {
  const row = document.createElement('div');
  row.className = 'legend';
  for (const [kind, text] of items) {
    const key = s('svg', { viewBox: '0 0 26 12' });
    if (kind.startsWith('line')) key.append(s('line', { x1: 1, y1: 6, x2: 25, y2: 6, class: `key-line ${kind.slice(5)}` }));
    else key.append(s('rect', { x: 6, y: 1, width: 14, height: 10, class: `key-box ${kind.slice(4)}` }));
    const span = document.createElement('span');
    span.append(key, text);
    row.append(span);
  }
  return row;
}
