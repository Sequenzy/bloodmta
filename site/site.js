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
  http201: 'BloodMTA returns HTTP 201 with a durable receipt after syncing each submission to disk.',
  http202: 'With opt-in HTTP 202, the initial response is provisional. A crash can lose pending mail. The client fetches every outstanding durable receipt, in groups of up to 128.',
  http201v9: 'The v9 journal retains delivery outcomes. BloodMTA waits for disk sync before returning HTTP 201.',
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
  byId('reserved-setup').hidden = !retained;
  byId('confirmation').hidden = !http;
  byId('extra-checks').hidden = host !== 'laptop' || policy !== 'http201';
  const comparison = byId('comparison');
  comparison.hidden = mode !== 'http201';
  if (!comparison.hidden) {
    const hits = rows.reduce((sum, row) => sum + row[policy].hits, 0);
    const trials = rows.length * 3;
    const version = retained ? 'Prewritten v9' : 'Original v6';
    comparison.textContent = version + ' with the stream client reached 2× KumoMTA in ' + hits + ' of ' + trials + ' pairs.';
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

// ASCII blood drip & bath backdrop behind hero
(function initBloodField() {
  const cv = byId('blood-field');
  if (!cv) return;
  const ctx = cv.getContext('2d');
  if (!ctx) return;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const cellW = 11;
  const cellH = 15;
  const trailGlyphs = ['█', '▓', '▒', '░', ':', '.', ' '];
  let cols = 0, rows = 0, streams = [], ripples = [], dpr = 1;

  function seed(i, randomY) {
    const len = 5 + ((i * 7 + Math.floor(Math.random() * 14)) % 16);
    const speed = 1.6 + Math.random() * 4.4;
    const active = Math.random() < 0.34;
    return {
      y: randomY ? Math.random() * (rows + 10) - 6 : -Math.random() * 24 - 2,
      speed,
      len,
      active,
      phase: Math.random() * Math.PI * 2,
      w: Math.random() < 0.25 ? 2 : 1,
    };
  }

  function resize() {
    const rect = cv.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    dpr = Math.min(devicePixelRatio || 1, 2);
    cv.width = Math.round(rect.width * dpr);
    cv.height = Math.round(rect.height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cols = Math.ceil(rect.width / cellW);
    rows = Math.ceil(rect.height / cellH);
    streams = Array.from({ length: cols }, (_, i) => seed(i, true));
    ripples = new Float32Array(cols);
  }

  function draw(t) {
    const w = cv.width / dpr;
    const h = cv.height / dpr;
    ctx.clearRect(0, 0, w, h);
    ctx.font = '600 13px "IBM Plex Mono", ui-monospace, monospace';
    ctx.textBaseline = 'top';

    const sec = t * 0.001;
    // Top oozing curtain + pooling blood bath at bottom
    const bathBase = rows - 4;
    for (let x = 0; x < cols; x++) {
      const s = streams[x];
      const px = x * cellW;

      // Top uneven viscous fringe
      const fringe = 1.6 + Math.sin(x * 0.41 + sec * 0.6) * 1.1 + Math.sin(x * 0.17 - sec * 0.35) * 1.2;
      for (let r = 0; r < fringe; r++) {
        ctx.fillStyle = r < 1 ? 'rgba(138, 16, 36, 0.55)' : 'rgba(220, 31, 58, 0.32)';
        ctx.fillText(r < 1 ? '▓' : '▒', px, r * cellH);
      }

      // Falling ASCII blood drips
      if (s.active) {
        const head = Math.floor(s.y);
        for (let k = 0; k < s.len; k++) {
          const r = head - k;
          if (r < 0 || r >= rows) continue;
          const fade = 1 - k / s.len;
          const ch = k === 0 ? '●' : k === 1 ? '▼' : trailGlyphs[Math.min(trailGlyphs.length - 1, Math.floor((k / s.len) * trailGlyphs.length))];
          if (ch === ' ') continue;
          const alpha = k === 0 ? 0.85 : 0.12 + fade * 0.48;
          ctx.fillStyle = k <= 1 ? `rgba(237, 16, 55, ${alpha})` : `rgba(170, 18, 42, ${alpha})`;
          ctx.fillText(ch, px, r * cellH);
        }
      }

      // Bottom shimmering blood bath + surface ripples
      const wave = Math.sin(x * 0.22 + sec * 1.4) * 0.8 + Math.cos(x * 0.09 - sec * 0.8) * 0.6 + ripples[x];
      const surface = Math.max(bathBase - 2, bathBase + wave);
      for (let r = Math.floor(surface); r < rows; r++) {
        const depth = r - surface;
        const ch = depth < 0.7 ? '~' : depth < 1.6 ? '░' : depth < 2.6 ? '▒' : '▓';
        const alpha = depth < 0.7 ? 0.65 : Math.min(0.55, 0.22 + depth * 0.1);
        ctx.fillStyle = depth < 0.7 ? `rgba(237, 16, 55, ${alpha})` : `rgba(130, 14, 34, ${alpha})`;
        ctx.fillText(ch, px, r * cellH);
      }
      ripples[x] *= 0.92;
    }
  }

  let last = 0;
  function tick(t) {
    const dt = last ? Math.min(0.05, (t - last) * 0.001) : 0.016;
    last = t;
    for (let x = 0; x < cols; x++) {
      const s = streams[x];
      if (!s.active) {
        if (Math.random() < dt * 0.08) {
          streams[x] = seed(x, false);
          streams[x].active = true;
        }
        continue;
      }
      s.y += s.speed * dt * 2.2;
      if (s.y >= rows - 4 && s.y - s.speed * dt * 2.2 < rows - 4) {
        for (let d = -2; d <= 2; d++) {
          if (x + d >= 0 && x + d < cols) ripples[x + d] -= (3 - Math.abs(d)) * 0.35;
        }
      }
      if (s.y - s.len > rows) {
        streams[x] = seed(x, false);
      }
    }
    draw(t);
    if (!reduced) requestAnimationFrame(tick);
  }

  resize();
  draw(0);
  if (!reduced) requestAnimationFrame(tick);
  addEventListener('resize', resize);
})();
