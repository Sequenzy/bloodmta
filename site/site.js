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
const metricPicker = byId('metric');
const buildPicker = byId('build');
const methods = {
  forced: byId('method').textContent,
  default: 'BloodMTA waits for disk sync. KumoMTA uses the default RocksDB sync policy, which can acknowledge mail before sync.',
  http201: 'BloodMTA returns HTTP 201 with a durable receipt after syncing each submission to disk.',
  http202: 'With opt-in HTTP 202, the initial response is provisional. A crash can lose pending mail. The client fetches every outstanding durable receipt, in groups of up to 128.',
  http201v7tuned: 'Tuned v7 uses the original stream client. BloodMTA waits for disk sync before returning 201.',
  http201v7tunedframed: 'Tuned v7 uses prebuilt HTTP requests, a blocking connection and an independent SMTP receiver for both MTAs. BloodMTA waits for disk sync before returning 201.',
  http201v7framed: 'Both MTAs use prebuilt HTTP requests on a blocking connection and a separate SMTP receiver process. The same experimental v7 build syncs before each 201. This tests the client change.',
  http201v7: 'The experimental v7 journal prepares disk space in advance. BloodMTA still syncs each submission before returning HTTP 201.',
};
const reports = byId('raw').href;
let host = 'server';
let mode = 'http201';

function render(data) {
  const chooseBuild = host === 'server' && mode === 'http201';
  const policy = chooseBuild ? buildPicker.value : mode;
  byId('series').hidden = !chooseBuild;
  const reserved = policy.startsWith('http201v7');
  const http = policy.startsWith('http');
  const rows = http ? data[host][policy] : data[host].rows;
  const metric = metricPicker.value;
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
  byId('conditions').textContent = data[host].conditions;
  byId('method').textContent = methods[policy];
  byId('smtp-setup').hidden = http;
  byId('http-setup').hidden = !http;
  byId('reserved-setup').hidden = !reserved;
  byId('confirmation').hidden = !http;
  byId('extra-checks').hidden = host !== 'laptop' || policy !== 'http201';
  const framed = policy.endsWith('framed');
  const tuned = policy.startsWith('http201v7tuned');
  const comparison = byId('comparison');
  comparison.hidden = mode !== 'http201';
  if (!comparison.hidden) {
    const hits = rows.reduce((sum, row) => sum + row[policy].hits, 0);
    const trials = rows.length * (reserved ? 6 : 3);
    const version = tuned ? 'Latest experimental build.' : reserved ? 'Earlier v7 experiment.' : 'Original v6 baseline.';
    const setup = framed ? 'The client prepares requests for both MTAs before timing. A separate process receives SMTP mail.'
      : 'Both MTAs use the original stream client.';
    comparison.textContent = version + ' ' + setup + ' BloodMTA reached 2× KumoMTA in ' + hits + ' of ' + trials + ' pairs.';
  }
  byId('tuned-setup').hidden = !tuned;
  byId('framed-setup').hidden = !framed;
  const report = tuned ? 'http-201-tuned-' + (framed ? 'prebuilt' : 'stream') + '.json'
    : framed ? 'http-201-framed.json' : reserved ? 'http-201-reserved.json' : 'http-' + policy.slice(4) + '-full.json';
  byId('raw').href = http
    ? reports.replace('/tree/', '/blob/') + '/' + host + '/' + report
    : reports + '/' + host;
  byId('unit').textContent = unit;
  byId('notice').textContent = metric !== 'rate' ? 'Median of ' + (reserved ? 'six' : 'three') + ' trials per workload'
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
      ratio.textContent = row[policy].ratio.toFixed(2) + '× · ' + row[policy].hits + (reserved ? '/6' : '/3');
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
    metricPicker.onchange = () => render(data);
    buildPicker.onchange = () => render(data);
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
