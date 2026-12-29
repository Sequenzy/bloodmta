const byId = id => document.getElementById(id);
const theme = byId('theme');
function setTheme(dark) {
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
  theme.setAttribute('aria-pressed', dark);
}
setTheme(true);
theme.hidden = false;
theme.onclick = () => setTheme(theme.getAttribute('aria-pressed') !== 'true');

const hosts = byId('hosts').children;
const policies = byId('options').children;
const metrics = byId('metrics').children;
const methods = {
  forced: 'Both servers wait for disk sync before acknowledging mail. KumoMTA uses forced sync and 32 SMTP server threads.',
  default: byId('method').textContent,
  http201: 'The prewritten v9 journal retains delivery outcomes. BloodMTA waits for disk sync before returning HTTP 201.',
  http202: 'With opt-in HTTP 202, the initial response is provisional. A crash can lose pending mail. The client fetches every outstanding durable receipt, in groups of up to 128.',
  http201v9: 'The prewritten v9 journal retains delivery outcomes. BloodMTA waits for disk sync before returning HTTP 201.',
};
const reports = byId('raw').href;
const defaultBuildsHtml = byId('builds-note').innerHTML;
const defaultSmtpSetup = byId('smtp-setup').textContent;
let host = 'ryzen5600x';
let mode = 'default';
let metric = 'rate';

function fmtMult(n) {
  return n >= 10 ? Math.round(n) + '×' : n.toFixed(1) + '×';
}

function fmtValue(metricName, stats) {
  if (metricName === 'rate') {
    return Math.round(stats.rate).toLocaleString('en-US') + ' /s';
  }
  if (metricName === 'us') {
    const ms = stats.us / 1000;
    return ms.toFixed(ms >= 10 ? 1 : 2) + ' ms';
  }
  const mb = stats.peak;
  return (mb >= 100 ? Math.round(mb).toLocaleString('en-US') : mb.toFixed(1)) + ' MB';
}

function badgeText(metricName, row, policy) {
  const blood = row.blood;
  const kumo = row[policy];
  if (metricName === 'rate') {
    const r = kumo.ratio || (blood.rate / kumo.rate);
    return r >= 1.05 ? fmtMult(r) + ' faster' : r.toFixed(2) + '×';
  }
  if (metricName === 'us') {
    const r = kumo.us / blood.us;
    return r >= 1.05 ? fmtMult(r) + ' less CPU' : (1 / r).toFixed(2) + '× CPU';
  }
  const r = kumo.peak / blood.peak;
  return r >= 1.05 ? fmtMult(r) + ' less RAM' : (1 / r).toFixed(2) + '× RAM';
}

function render(data) {
  const entry = data[host];
  const hasHttp = Boolean(entry.http201 || entry.http201v9);
  if (!hasHttp && mode.startsWith('http')) mode = 'default';
  const retained = host === 'server' && mode === 'http201';
  const policy = retained ? 'http201v9' : mode;
  const http = policy.startsWith('http');
  const rows = http ? entry[policy] : entry.rows;
  const unit = {
    rate: (http ? 'Confirmed emails per second' : 'Delivered emails per second') + ' · higher is better',
    us: 'CPU time per email (milliseconds) · lower is better',
    peak: 'Peak memory (MB) · lower is better',
  }[metric];
  const maximum = Math.max(...rows.flatMap(row => [row.blood[metric], row[policy][metric]]));
  for (const button of hosts) button.setAttribute('aria-pressed', button.dataset.host === host);
  for (const button of policies) {
    const isHttpBtn = button.dataset.policy.startsWith('http');
    button.hidden = isHttpBtn && !hasHttp;
    button.setAttribute('aria-pressed', button.dataset.policy === mode);
  }
  for (const button of metrics) button.setAttribute('aria-pressed', button.dataset.metric === metric);
  const buildsEl = byId('builds-note');
  if (entry.build) {
    buildsEl.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = 'Measured builds. ';
    buildsEl.append(strong, entry.build);
  } else {
    buildsEl.innerHTML = defaultBuildsHtml;
  }
  byId('conditions').textContent = entry.conditions;
  byId('smtp-setup').textContent = entry.unique
    ? 'Each trial sends 20,000 messages with unique deterministic bodies over 200 SMTP connections to a compiled loopback sink, with up to 50 outgoing connections across 50 domains. Signed runs use DKIM with RSA-2048.'
    : defaultSmtpSetup;
  byId('method').textContent = methods[policy];
  byId('smtp-setup').hidden = http;
  byId('http-setup').hidden = !http;
  byId('reserved-setup').hidden = mode !== 'http201';
  byId('confirmation').hidden = !http;
  byId('extra-checks').hidden = true;
  const comparison = byId('comparison');
  comparison.hidden = !retained;
  if (!comparison.hidden) {
    const hits = rows.reduce((sum, row) => sum + row[policy].hits, 0);
    const trials = rows.length * 3;
    comparison.textContent = 'Prewritten v9 with the stream client reached 2× KumoMTA in ' + hits + ' of ' + trials + ' pairs.';
  }
  byId('retained-setup').hidden = !retained;
  byId('other-runs').hidden = !retained;
  const report = 'http-' + policy.slice(4) + '-full.json';
  const rawEl = byId('raw');
  if (entry.proof) {
    rawEl.href = entry.proof;
    rawEl.textContent = 'raw json proof ↓';
  } else {
    rawEl.href = retained ? reports.replace('/tree/', '/blob/') + '/RETAINED.md' : http
      ? reports.replace('/tree/', '/blob/') + '/' + host + '/' + report
      : reports + '/' + host;
    rawEl.textContent = 'raw reports ↗';
  }
  byId('unit').textContent = unit;
  byId('notice').textContent = 'Median of 3 alternating trials per workload';
  byId('cpu-note').hidden = metric !== 'us';
  const chart = byId('chart');
  chart.replaceChildren();
  for (const row of rows) {
    const group = document.createElement('div');
    group.className = 'bench-group';

    const caption = document.createElement('div');
    caption.className = 'caption';
    const title = document.createElement('strong');
    title.textContent = row.label;
    const badge = document.createElement('span');
    badge.className = 'ratio';
    badge.textContent = badgeText(metric, row, policy);
    caption.append(title, badge);
    group.append(caption);

    for (const [name, kind, stats] of [['BloodMTA', 'blood', row.blood], ['KumoMTA', 'kumo', row[policy]]]) {
      const bar = document.createElement('div');
      bar.className = 'bar ' + kind;
      const label = document.createElement('span');
      label.className = 'bar-name';
      label.textContent = name;
      const track = document.createElement('div');
      track.className = 'track';
      const fill = document.createElement('i');
      fill.style.width = Math.max(2, 100 * stats[metric] / maximum) + '%';
      track.append(fill);
      const val = document.createElement('span');
      val.className = 'bar-val';
      val.textContent = fmtValue(metric, stats);
      bar.append(label, track, val);
      group.append(bar);
    }
    chart.append(group);
  }
}

fetch('./benchmarks.json')
  .then(response => response.json())
  .then(data => {
    for (const button of hosts) button.onclick = () => { host = button.dataset.host; render(data); };
    for (const button of policies) button.onclick = () => { mode = button.dataset.policy; render(data); };
    for (const button of metrics) button.onclick = () => { metric = button.dataset.metric; render(data); };
    render(data);
    byId('benchmark-controls').hidden = false;
  })
  .catch(() => {
    byId('notice').textContent = 'Chart unavailable. See the raw results or serve this directory over HTTP.';
  });

for (const button of document.querySelectorAll('[data-copy]')) {
  const target = byId(button.dataset.copy);
  const label = button.textContent;
  button.hidden = false;
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(target.textContent);
      button.textContent = 'Copied';
    } catch {
      getSelection().selectAllChildren(target);
      button.textContent = 'Selected · copy manually';
    }
    setTimeout(() => { button.textContent = label; }, 3000);
  };
}

function revealSetup() {
  if (location.hash === '#api-setup') byId('api-setup').open = true;
}
addEventListener('hashchange', revealSetup);
document.querySelector('a[href="#api-setup"]').onclick = () => { byId("api-setup").open = true; };
revealSetup();

// Whisper-subtle dark crimson ink field behind hero (blood-lang style)
(function initBloodField() {
  const cv = byId('blood-field');
  if (!cv) return;
  const ctx = cv.getContext('2d');
  if (!ctx) return;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let w = 0, h = 0, dpr = 1;

  const blooms = [
    { bx: 0.24, by: 0.30, rx: 0.32, ry: 0.45, ax: 0.03, ay: 0.03, sp: 0.10, ph: 0.0, c: [120, 10, 26], a: 0.22 },
    { bx: 0.72, by: 0.44, rx: 0.30, ry: 0.40, ax: 0.035, ay: 0.025, sp: 0.08, ph: 2.4, c: [96, 8, 22], a: 0.16 },
    { bx: 0.48, by: 0.20, rx: 0.24, ry: 0.32, ax: 0.025, ay: 0.02, sp: 0.12, ph: 4.3, c: [148, 16, 36], a: 0.12 },
  ];

  function resize() {
    const rect = cv.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    dpr = Math.min(devicePixelRatio || 1, 2);
    w = rect.width;
    h = rect.height;
    cv.width = Math.round(w * dpr);
    cv.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function draw(t) {
    ctx.clearRect(0, 0, w, h);
    const sec = t * 0.001;
    for (let i = 0; i < blooms.length; i++) {
      const p = blooms[i];
      const cx = (p.bx + Math.sin(sec * p.sp + p.ph) * p.ax) * w;
      const cy = (p.by + Math.cos(sec * p.sp * 0.8 + p.ph) * p.ay) * h;
      const r = Math.max(w * p.rx, h * p.ry);
      const g = ctx.createRadialGradient(cx, cy, 0, cx, cy, r);
      g.addColorStop(0, `rgba(${p.c[0]}, ${p.c[1]}, ${p.c[2]}, ${p.a})`);
      g.addColorStop(0.55, `rgba(${p.c[0]}, ${p.c[1]}, ${p.c[2]}, ${p.a * 0.28})`);
      g.addColorStop(1, `rgba(${p.c[0]}, ${p.c[1]}, ${p.c[2]}, 0)`);
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, w, h);
    }
  }

  function tick(t) {
    draw(t);
    if (!reduced) requestAnimationFrame(tick);
  }

  resize();
  draw(0);
  if (!reduced) requestAnimationFrame(tick);
  addEventListener('resize', resize);
})();
