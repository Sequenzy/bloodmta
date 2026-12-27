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

const options = byId('options');
const forcedMethod = byId('method').textContent;
const units = [
  'Delivered messages per second',
  'Delivered messages per second',
  'Peak resident memory in MiB · lower is better'
];

function number(value) {
  const clean = String(value).trim().replaceAll(',', '').replace(/[×x]$/, '');
  return /^\d+(\.\d+)?$/.test(clean) ? Number(clean) : null;
}

function render(rows, index) {
  [...options.children].forEach((button, i) => button.setAttribute('aria-pressed', i === index));
  byId('method').textContent = index === 0
    ? forcedMethod
    : 'Each trial sends 20,000 messages with repeated bodies over 200 connections. BloodMTA waits for disk sync. KumoMTA uses its default SMTP policy, which can acknowledge mail before sync. Signed runs use DKIM with RSA-2048.';
  byId('unit').textContent = units[index];
  byId('cpu-note').hidden = !rows.some(row => row.cpu);
  const chart = byId('chart');
  chart.replaceChildren();
  const max = Math.max(...rows.flatMap(row => [number(row.blood), number(row.kumo)]));
  let pending = false;
  for (const row of rows) {
    const caption = document.createElement('div');
    caption.className = 'caption';
    const title = document.createElement('strong');
    title.textContent = row.label;
    caption.append(title);
    const complete = number(row.blood) !== null && number(row.kumo) !== null;
    if (complete && number(row.ratio) !== null) {
      const ratio = document.createElement('span');
      ratio.textContent = number(row.ratio) + '×';
      caption.append(ratio);
    }
    chart.append(caption);
    for (const [name, key] of [['BloodMTA', 'blood'], ['KumoMTA', 'kumo']]) {
      const value = row[key];
      const bar = document.createElement('div');
      bar.className = 'bar';
      const track = document.createElement('div');
      track.className = 'track';
      const fill = document.createElement('i');
      fill.style.width = (complete && max ? 100 * number(value) / max : 0) + '%';
      track.append(fill);
      bar.append(name, track, complete ? number(value).toLocaleString('en-US') : '—');
      const cpu = row.cpu?.[key];
      if (cpu) {
        const usage = document.createElement('span');
        usage.className = 'cpu';
        usage.textContent = cpu.cores.toFixed(2) + ' cores · ' + cpu.us.toLocaleString('en-US') + ' µs/msg';
        bar.append(usage);
      }
      chart.append(bar);
    }
    pending ||= !complete;
  }
  byId('notice').textContent = pending ? '— Measurements pending.' :
    index === 2 ? '' : 'Median paired ratio · BloodMTA / KumoMTA';
}

fetch('./benchmarks.json')
  .then(response => response.json())
  .then(groups => {
    render(groups[0], 0);
    [...options.children].forEach((button, i) => {
      button.onclick = () => render(groups[i], i);
    });
    options.hidden = false;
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
