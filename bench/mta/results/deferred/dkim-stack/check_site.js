const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const site = path.resolve(__dirname, '../../../../../site');
const html = fs.readFileSync(path.join(site, 'index.html'), 'utf8');
const data = JSON.parse(fs.readFileSync(process.argv[2] || path.join(site, 'benchmarks.json'), 'utf8'));
class Element {
  constructor() {
    this.children = [];
    this.textContent = '';
    this.style = {};
    this.dataset = {};
    this.hidden = true;
    this.checked = false;
  }
  append(...s) {
    this.children.push(...s);
  }
  setAttribute(name, val) {
    this[name] = String(val);
  }
  getAttribute(name) {
    return this[name];
  }
  replaceChildren() {
    this.children = [];
  }
}
const elements = Object.fromEntries(
  [...html.matchAll(/id="([\w-]+)"([^>]*)>/g)].map(([all, id, attrs]) => {
    const element = new Element();
    element.href = attrs.match(/href="([^"]+)"/)?.[1];
    return [id, element];
  }),
);
for (const [group, param] of [
  ['hosts', 'host'],
  ['options', 'policy'],
]) {
  const block = html.split('<div id="' + group + '"')[1].split('</div>')[0];
  elements[group].children = [...block.matchAll(/data-(host|policy)="([^"]+)"/g)].map(([all, key, value]) => {
    assert.equal(param, key);
    const el = new Element();
    el.dataset[key] = value;
    return el;
  });
  assert.deepEqual(
    elements[group].children.map((button) => button.dataset[param]),
    param === 'host' ? ['server', 'laptop'] : ['default', 'forced', 'http201', 'http202'],
  );
}
assert(html.includes('data-host="server" aria-pressed="true"'));
assert(html.includes('data-policy="default" aria-pressed="true"'));
const policies = ['forced', 'default', 'http201', 'http202', 'http201v7', 'http201v7framed', 'http201v7tuned', 'http201v7tunedframed'];
function values(id) {
  const block = html.split('<select id="' + id + '">')[1].split('</select>')[0];
  return [...block.matchAll(/<option value="([a-z0-9]+)">/g)].map((m) => m[1]);
}
const builds = values('build');
assert.deepEqual(builds, [policies[6], policies[7], policies[4], policies[5], policies[2]]);
elements.build.value = builds[0];
const metrics = values('metric');
assert.deepEqual(metrics, ['rate', 'cpu', 'us', 'peak']);
elements.metric.value = metrics[0];
elements.method.textContent = html.split('<p id="method">')[1].split('</p>')[0];
const document = {
  getElementById: (name) => elements[name],
  documentElement: new Element(),
  createElement: () => new Element(),
  querySelectorAll: () => [],
  querySelector: () => new Element(),
};
vm.runInNewContext(fs.readFileSync(path.join(site, 'site.js'), 'utf8'), {
  document,
  fetch: async () => ({ json: async () => data }),
  matchMedia: () => ({ matches: false }),
  location: { hash: '' },
  addEventListener: () => {},
});
function inspect(hostIndex, policyIndex, metric) {
  const host = elements.hosts.children[hostIndex].dataset.host;
  const policy = policies[policyIndex];
  const mode = policy.startsWith('http201') ? 'http201' : policy;
  assert.equal(elements.series.hidden, host !== 'server' || mode !== 'http201');
  assert.equal(elements.comparison.hidden, mode !== 'http201');
  if (mode === 'http201') {
    if (host === 'server') assert.equal(elements.build.value, policy);
    const build = policyIndex >= 6 ? 'Latest experimental' : policyIndex >= 4 ? 'Earlier v7' : 'Original v6';
    assert(elements.comparison.textContent.includes(build));
    const hits = data[host][policy].reduce((sum, row) => sum + row[policy].hits, 0);
    assert(elements.comparison.textContent.includes(hits + ' of ' + (policyIndex >= 4 ? 36 : 18) + ' pairs.'));
    assert(elements.comparison.textContent.includes(policy.endsWith('framed') ? 'before timing' : 'stream client'));
  }
  const http = policyIndex >= 2;
  const reserved = policy.startsWith('http201v7');
  assert.equal(elements.hosts.children[hostIndex]['aria-pressed'], 'true');
  assert.equal(elements.hosts.children[1 - hostIndex]['aria-pressed'], 'false');
  for (const button of elements.options.children) {
    assert.equal(button['aria-pressed'], String(button.dataset.policy === mode));
  }
  assert.equal(elements.metric.value, metric);
  const report = ['', '', '/http-201-full.json', '/http-202-full.json', '/http-201-reserved.json', '/http-201-framed.json', '/http-201-tuned-stream.json', '/http-201-tuned-prebuilt.json'][policyIndex];
  assert(elements.raw.href.endsWith('/dkim-stack/' + host + report));
  assert(elements.raw.href.includes(http ? '/blob/main/' : '/tree/main/'));
  assert.equal(elements.conditions.textContent, data[host].conditions);
  assert(
    elements.method.textContent.includes(
      ['forced sync', 'default RocksDB', 'HTTP 201', 'provisional', 'experimental v7', 'prebuilt HTTP', 'original stream', 'prebuilt HTTP'][policyIndex],
    ),
  );
  assert.equal(elements['smtp-setup'].hidden, http);
  assert.equal(elements['http-setup'].hidden, !http);
  assert.equal(elements['reserved-setup'].hidden, !reserved);
  assert.equal(elements['framed-setup'].hidden, policyIndex !== 5 && policyIndex !== 7);
  assert.equal(elements['tuned-setup'].hidden, policyIndex < 6);
  assert.equal(elements.confirmation.hidden, !http);
  assert.equal(elements['extra-checks'].hidden, host !== 'laptop' || policy !== 'http201');
  assert(
    elements.unit.textContent.includes(
      {
        rate: http ? 'Confirmed messages' : 'Delivered messages',
        cpu: host === 'server' ? '4 available CPUs' : '8 available CPUs',
        us: 'CPU time per email',
        peak: 'Peak resident memory',
      }[metric],
    ),
  );
  if (metric !== 'rate') assert(elements.notice.textContent.includes(reserved ? 'six' : 'three'));
  assert.equal(elements.chart.children.length, 18);
  assert.equal(elements['cpu-note'].hidden, metric === 'peak');
  const rows = http ? data[host][policy] : data[host].rows;
  assert.equal(rows.length, 6);
  const max =
    metric === 'cpu' ? 100 : Math.max(...rows.flatMap((row) => [row.blood[metric], row[policy][metric]]));
  rows.forEach((g, j) => {
    const cap = elements.chart.children[j * 3];
    assert.equal(cap.children[0].textContent, g.label);
    if (metric === 'rate')
      assert.equal(cap.children[1].textContent, g[policy].ratio.toFixed(2) + '× · ' + g[policy].hits + (reserved ? '/6' : '/3'));
    else assert.equal(cap.children.length, 1);
    for (let k = 1; k <= 2; k++) {
      const bar = elements.chart.children[j * 3 + k],
        stats = g[k === 1 ? 'blood' : policy];
      assert(Math.abs(stats.cpu - (stats.cores * 100) / data[host].cpus) < 0.18);
      const cpu = stats.cpu.toFixed(1) + '%';
      const time = stats.us.toLocaleString('en-US', { minimumFractionDigits: 1 });
      const cores = stats.cores.toFixed(2) + ' cores';
      const value =
        metric === 'cpu'
          ? cpu
          : stats[metric].toLocaleString('en-US', { minimumFractionDigits: metric === 'rate' ? 0 : 1 });
      assert.equal(bar.children[2], value);
      assert.equal(parseFloat(bar.children[1].children[0].style.width), (100 * stats[metric]) / max);
      if (metric === 'peak') assert.equal(bar.children.length, 3);
      else {
        const usage = bar.children[3].textContent;
        if (metric !== 'cpu') assert(usage.includes(cpu + ' CPU'));
        if (metric !== 'us') assert(usage.includes(time + ' µs/msg'));
        if (metric !== 'rate') assert(usage.includes(cores));
      }
    }
  });
}
setImmediate(() => {
  assert.equal(elements['benchmark-controls'].hidden, false);
  assert(html.includes('dkim-stack/candidate.patch'));
  assert(html.includes('dkim-stack/HTTP.md'));
  assert(html.includes('dkim-stack/RESERVED.md'));
  assert(html.includes('reserved_journal = true'));
  assert.equal(data.laptop.http201v7, undefined);
  assert.equal(data.server.http201v7.length, 6);
  assert.equal(data.laptop.http201v7framed, undefined);
  assert.equal(data.server.http201v7framed.length, 6);
  assert(html.includes('dkim-stack/FRAMED.md'));
  assert(html.includes('dkim-stack/TUNED.md'));
  for (const key of ['http201v7tuned', 'http201v7tunedframed']) {
    assert.equal(data.laptop[key], undefined);
    assert.equal(data.server[key].length, 6);
  }
  inspect(0, 1, 'rate');
  elements.options.children[2].onclick();
  inspect(0, 6, 'rate');
  for (const hostIndex of [1, 0]) {
    elements.hosts.children[hostIndex].onclick();
    for (const tab of elements.options.children) {
      tab.onclick();
      const buildOptions = !elements.series.hidden ? builds : [tab.dataset.policy];
      for (const build of buildOptions) {
        if (!elements.series.hidden) {
          elements.build.value = build;
          elements.build.onchange();
        }
        for (const metric of metrics) {
          elements.metric.value = metric;
          elements.metric.onchange();
          inspect(hostIndex, policies.indexOf(build), metric);
        }
      }
    }
  }
  elements.options.children[2].onclick();
  for (const build of builds) {
    elements.build.value = build;
    elements.build.onchange();
    inspect(0, policies.indexOf(build), 'peak');
    elements.hosts.children[1].onclick();
    inspect(1, 2, 'peak');
    elements.hosts.children[0].onclick();
    inspect(0, policies.indexOf(build), 'peak');
  }
  console.log(
    'Both hosts, server-only 201 v7, laptop transition, both HTTP clients, all 48 views, ratios, hits, bars and links passed.',
  );
});
