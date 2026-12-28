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
  http201v7tuned: 'Tuned v7 uses the original stream client. BloodMTA waits for disk sync before returning 201.',
};
const reports = byId('raw').href;
let host = 'server';
let mode = 'default';
let metric = 'rate';

function render(data) {
  const tuned = host === 'server' && mode === 'http201';
  const policy = tuned ? 'http201v7tuned' : mode;
  const http = policy.startsWith('http');
  const rows = http ? data[host][policy] : data[host].rows;
  const unit = {
    rate: http ? 'Confirmed messages per second' : 'Delivered messages per second',
    cpu: 'Average CPU usage · share of ' + data[host].cpus + ' available CPUs',
    us: 'CPU time per email in µs · lower is better',
    peak: 'Peak resident memory in MiB · lower is better',
  }[metric];
  const maximum = metric === 'cpu' ? 100
    : Math.max(...rows.flatMap(row => [row.blood[metric], row[policy][metric]]));
  for (const button of hosts) button.setAttribute('aria-pressed', button.dataset.host === host);
  for (const button of policies) {
    button.setAttribute('aria-pressed', button.dataset.policy === mode);
  }
  for (const button of metrics) button.setAttribute('aria-pressed', button.dataset.metric === metric);
  byId('conditions').textContent = data[host].conditions;
  byId('method').textContent = methods[policy];
  byId('smtp-setup').hidden = http;
  byId('http-setup').hidden = !http;
  byId('reserved-setup').hidden = !tuned;
  byId('confirmation').hidden = !http;
  byId('extra-checks').hidden = host !== 'laptop' || policy !== 'http201';
  const comparison = byId('comparison');
  comparison.hidden = mode !== 'http201';
  if (!comparison.hidden) {
    const hits = rows.reduce((sum, row) => sum + row[policy].hits, 0);
    const trials = rows.length * (tuned ? 6 : 3);
    const version = tuned ? 'Tuned v7' : 'Original v6';
    comparison.textContent = version + ' with the stream client reached 2× KumoMTA in ' + hits + ' of ' + trials + ' pairs.';
  }
  byId('tuned-setup').hidden = !tuned;
  byId('other-runs').hidden = !tuned;
  const report = tuned ? 'http-201-tuned-stream.json' : 'http-' + policy.slice(4) + '-full.json';
  byId('raw').href = http
    ? reports.replace('/tree/', '/blob/') + '/' + host + '/' + report
    : reports + '/' + host;
  byId('unit').textContent = unit;
  byId('notice').textContent = metric !== 'rate' ? 'Median of ' + (tuned ? 'six' : 'three') + ' trials per workload'
    : 'Paired median vs KumoMTA · rounds reaching 2×';
  byId('cpu-note').hidden = metric === 'peak';
  const chart = byId('chart');
  chart.replaceChildren();
  for (const row of rows) {
    const caption = document.createElement('div');
    caption.className = 'caption';
    const title = document.createElement('strong');
    title.textContent = row.label;
    caption.append(title);
    if (metric === 'rate') {
      const ratio = document.createElement('span');
      ratio.textContent = row[policy].ratio.toFixed(2) + '× · ' + row[policy].hits + (tuned ? '/6' : '/3');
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
      const cpu = stats.cpu.toFixed(1) + '%';
      const time = stats.us.toLocaleString('en-US', { minimumFractionDigits: 1 });
      const value = metric === 'cpu' ? cpu : stats[metric].toLocaleString('en-US', {
        minimumFractionDigits: metric === 'rate' ? 0 : 1,
      });
      bar.append(name, track, value);
      if (metric !== 'peak') {
        const usage = document.createElement('span');
        usage.className = 'cpu';
        const cores = stats.cores.toFixed(2) + ' cores';
        usage.textContent = metric === 'us' ? cpu + ' CPU · ' + cores
          : (metric === 'cpu' ? cores : cpu + ' CPU') + ' · ' + time + ' µs/msg';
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
