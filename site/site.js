const byId = id => document.getElementById(id);
const theme = byId('theme');
const system = matchMedia('(prefers-color-scheme: dark)');
function setTheme(dark) {
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
  theme.setAttribute('aria-pressed', dark);
}
setTheme(system.matches);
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
let host = 'server';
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
  const retained = host === 'server' && mode === 'http201';
  const policy = retained ? 'http201v9' : mode;
  const http = policy.startsWith('http');
  const rows = http ? data[host][policy] : data[host].rows;
  const unit = {
    rate: (http ? 'Confirmed emails per second' : 'Delivered emails per second') + ' · higher is better',
    us: 'CPU time per email (milliseconds) · lower is better',
    peak: 'Peak memory (MB) · lower is better',
  }[metric];
  const maximum = Math.max(...rows.flatMap(row => [row.blood[metric], row[policy][metric]]));
  for (const button of hosts) button.setAttribute('aria-pressed', button.dataset.host === host);
  for (const button of policies) button.setAttribute('aria-pressed', button.dataset.policy === mode);
  for (const button of metrics) button.setAttribute('aria-pressed', button.dataset.metric === metric);
  byId('conditions').textContent = data[host].conditions;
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
  byId('raw').href = retained ? reports.replace('/tree/', '/blob/') + '/RETAINED.md' : http
    ? reports.replace('/tree/', '/blob/') + '/' + host + '/' + report
    : reports + '/' + host;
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
    badge.className = 'tag';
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
