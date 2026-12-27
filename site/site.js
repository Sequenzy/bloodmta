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
const peak = byId('peak');
const methods = {
  forced: byId('method').textContent,
  default: 'BloodMTA waits for disk sync. KumoMTA uses the default RocksDB sync policy, which can acknowledge mail before sync.',
  http201: 'BloodMTA returns HTTP 201 with a durable receipt after syncing each submission to disk.',
  http202: 'With opt-in HTTP 202, the initial response is provisional. A crash can lose pending mail. The client fetches every outstanding durable receipt, in groups of up to 128.',
};
const reports = byId('raw').href;
let host = 'laptop';
let policy = 'forced';

function render(data) {
  const http = policy.startsWith('http');
  const rows = http ? data[host][policy] : data[host].rows;
  const metric = peak.checked ? 'peak' : 'rate';
  const unit = peak.checked ? 'Peak resident memory in MiB · lower is better'
    : http ? 'Confirmed messages per second' : 'Delivered messages per second';
  const maximum = Math.max(...rows.flatMap(row => [row.blood[metric], row[policy][metric]]));
  for (const button of hosts) button.setAttribute('aria-pressed', button.dataset.host === host);
  for (const button of policies) button.setAttribute('aria-pressed', button.dataset.policy === policy);
  byId('conditions').textContent = data[host].conditions;
  byId('method').textContent = methods[policy];
  byId('smtp-setup').hidden = http;
  byId('http-setup').hidden = !http;
  byId('confirmation').hidden = !http;
  byId('extra-checks').hidden = host !== 'laptop' || policy !== 'http201';
  byId('raw').href = http
    ? reports.replace('/tree/', '/blob/') + '/' + host + '/http-' + policy.slice(4) + '-full.json'
    : reports + '/' + host;
  byId('unit').textContent = unit;
  byId('notice').textContent = peak.checked ? 'Median of three trials per workload'
    : 'Paired median vs KumoMTA · rounds reaching 2×';
  byId('cpu-note').hidden = peak.checked;
  const chart = byId('chart');
  chart.replaceChildren();
  for (const row of rows) {
    const caption = document.createElement('div');
    caption.className = 'caption';
    const title = document.createElement('strong');
    title.textContent = row.label;
    caption.append(title);
    if (!peak.checked) {
      const ratio = document.createElement('span');
      ratio.textContent = row[policy].ratio.toFixed(2) + '× · ' + row[policy].hits + '/3';
      caption.append(ratio);
    }
    chart.append(caption);
    for (const [name, stats] of [['BloodMTA', row.blood], ['KumoMTA', row[policy]]]) {
      const bar = document.createElement('div');
      bar.className = 'bar';
      const track = document.createElement('div');
      track.className = 'track';
      const fill = document.createElement('i');
      fill.style.width = 100 * stats[metric] / maximum + '%';
      track.append(fill);
      bar.append(name, track, stats[metric].toLocaleString('en-US', { minimumFractionDigits: peak.checked ? 1 : 0 }));
      if (!peak.checked) {
        const usage = document.createElement('span');
        usage.className = 'cpu';
        usage.textContent = stats.cores.toFixed(2) + ' cores · ' + stats.us.toLocaleString('en-US', { minimumFractionDigits: 1 }) + ' µs/msg';
        bar.append(usage);
      }
      chart.append(bar);
    }
  }
}

fetch('./benchmarks.json')
  .then(response => response.json())
  .then(data => {
    for (const button of hosts) button.onclick = () => { host = button.dataset.host; render(data); };
    for (const button of policies) button.onclick = () => { policy = button.dataset.policy; render(data); };
    peak.onchange = () => render(data);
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
