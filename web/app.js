(() => {
  'use strict';

  const $ = id => document.getElementById(id);
  const state = {
    configs: [],
    policy: null,
    policyToken: 0,
    runId: null,
    timer: null,
    result: null,
    logs: [],
    running: false,
  };
  const SEV = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const OUTCOME_ORDER = { vuln: 0, error: 1, unknown: 2, inconclusive: 3, info: 4, pass: 5, skipped: 6 };

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key === 'onclick') node.addEventListener('click', value);
      else node.setAttribute(key, value);
    }
    for (const child of children) {
      if (child === undefined || child === null) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function setStatus(text, kind) {
    $('statusText').textContent = text;
    $('statusDot').className = 'dot' + (kind ? ' ' + kind : '');
  }

  async function fetchJson(url, options) {
    const res = await fetch(url, options);
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { error: text };
    }
    if (!res.ok) throw new Error((data && data.error) || res.status + ' ' + res.statusText);
    return data;
  }

  function setRunning(running) {
    state.running = running;
    for (const id of [
      'scan',
      'presetMatrix',
      'presetBola',
      'presetDry',
      'refreshConfigs',
      'config',
      'scope',
      'safe',
      'bola',
      'bypass',
      'bypassWrites',
      'dryRun',
      'confirmWrites',
      'singleEndpoint',
      'customOnly',
      'outDir',
    ]) {
      const node = $(id);
      if (node) node.disabled = running;
    }
    for (const input of document.querySelectorAll('#roles input')) input.disabled = running;
    updateRunLabel();
  }

  function updateRunLabel() {
    $('scan').textContent = $('safe').checked ? 'Run safe scan' : 'Run scan';
  }

  function updateWriteWarning() {
    $('writeWarning').classList.toggle('hidden', $('safe').checked);
    if ($('safe').checked) {
      $('confirmWrites').checked = false;
      $('bypassWrites').checked = false;
    }
    updateRunLabel();
  }

  function updateScope() {
    const scope = $('scope').value;
    $('singleWrap').hidden = scope !== 'single';
    $('customWrap').hidden = scope !== 'custom';
    $('scopeHelp').textContent =
      scope === 'coverage'
        ? 'Test every endpoint allowed by the selected config.'
        : scope === 'single'
          ? 'Test one endpoint. Choose from the datalist or paste a method/path.'
          : 'Test only the method/path patterns listed below.';
  }

  function currentConfig() {
    return $('config').value;
  }

  async function loadConfigs() {
    try {
      const data = await fetchJson('/api/configs');
      state.configs = data.configs || [];
      const select = $('config');
      const previous = select.value;
      select.textContent = '';
      for (const cfg of state.configs) {
        select.append(el('option', { value: cfg.path, title: cfg.relative }, cfg.name));
      }
      if (state.configs.length === 0) {
        setStatus('No config files found', 'fail');
        $('policySummary').textContent = 'No scan config files were found in ' + data.configDir;
        return;
      }
      const preferred =
        state.configs.find(c => c.name === 'scan.matrix-read.config.yaml') ||
        state.configs.find(c => c.name === 'scan.config.yaml') ||
        state.configs[0];
      const chosen = state.configs.some(c => c.path === previous) ? previous : preferred.path;
      select.value = chosen;
      if (data.outDir && (!$('outDir').value || $('outDir').value === 'reports/gui')) {
        $('outDir').value = data.outDir;
      }
      await loadPolicy();
    } catch (error) {
      setStatus('Cannot load configs', 'fail');
      $('policySummary').textContent = 'Cannot load configs: ' + error.message;
    }
  }

  async function loadPolicy() {
    const config = currentConfig();
    if (!config) return;
    const token = ++state.policyToken;
    setStatus('Loading policy…', 'running');
    $('policySummary').textContent = 'Loading policy…';
    try {
      const policy = await fetchJson('/api/policy?config=' + encodeURIComponent(config));
      if (token !== state.policyToken) return;
      state.policy = policy;
      renderRoles(policy.roles || []);
      renderPolicy(policy);
      $('policySummary').textContent =
        policy.coveredCount +
        '/' +
        policy.endpointCount +
        ' endpoints in scope · ' +
        (policy.roles || []).length +
        ' roles · ' +
        policy.target;
      const list = $('endpointOptions');
      list.textContent = '';
      for (const endpoint of policy.endpoints || []) {
        list.append(el('option', { value: endpoint.key }));
      }
      if (!state.running) setStatus('Idle', '');
    } catch (error) {
      if (token !== state.policyToken) return;
      state.policy = null;
      $('roles').textContent = '';
      $('policySummary').textContent = 'Policy load failed: ' + error.message;
      const root = $('policy');
      root.textContent = '';
      root.append(el('div', { class: 'warning', text: 'Policy load failed: ' + error.message }));
      if (!state.running) setStatus('Policy error', 'fail');
    }
  }

  function renderRoles(roles) {
    const container = $('roles');
    const hadInputs = container.querySelectorAll('input').length > 0;
    const knownRoles = new Set([...container.querySelectorAll('input')].map(input => input.value));
    const previous = new Set(
      [...container.querySelectorAll('input:checked')].map(input => input.value),
    );
    container.textContent = '';
    for (const entry of roles) {
      const input = el('input', { type: 'checkbox', value: entry.role });
      input.checked = hadInputs ? !knownRoles.has(entry.role) || previous.has(entry.role) : true;
      container.append(el('label', { class: 'check' }, input, entry.role + ' (' + entry.allowedCount + ')'));
    }
    if (roles.length === 0) {
      container.append(el('span', { class: 'muted', text: 'No roles in config.' }));
    }
  }

  function renderPolicy(policy) {
    const root = $('policy');
    root.textContent = '';
    root.append(el('h2', {}, 'Policy — ' + policy.name));
    root.append(
      el(
        'div',
        { class: 'muted' },
        'Target ' +
          policy.target +
          ' · mode ' +
          policy.mode +
          ' · infer ' +
          policy.infer +
          ' · default ' +
          policy.defaultPolicy +
          ' · spec ' +
          policy.spec,
      ),
    );

    if ((policy.unmatchedRules || []).length > 0) {
      root.append(el('h3', {}, 'Policy entries that match no endpoint'));
      const list = el('ul', { class: 'plain' });
      for (const rule of policy.unmatchedRules) list.append(el('li', {}, el('code', {}, rule)));
      root.append(list);
    }

    root.append(el('h3', {}, 'Decisions per role'));
    const roleBody = el('tbody');
    for (const entry of policy.roles || []) {
      roleBody.append(
        el(
          'tr',
          {},
          el('td', {}, el('code', {}, entry.role)),
          el('td', { class: 'num' }, String(entry.allowedCount)),
          el('td', { class: 'num' }, String(entry.deniedCount)),
          el('td', { class: 'num' }, String(entry.unknownCount)),
        ),
      );
    }
    root.append(
      el(
        'table',
        {},
        el(
          'thead',
          {},
          el(
            'tr',
            {},
            el('th', {}, 'Role'),
            el('th', { class: 'num' }, 'Allowed'),
            el('th', { class: 'num' }, 'Denied'),
            el('th', { class: 'num' }, 'Unknown'),
          ),
        ),
        roleBody,
      ),
    );

    root.append(el('h3', {}, 'Coverage patterns'));
    if ((policy.coverage || []).length === 0) {
      root.append(el('div', { class: 'muted' }, 'No coverage patterns: all spec endpoints are in scope.'));
    } else {
      const list = el('ul', { class: 'plain' });
      for (const pattern of policy.coverage) list.append(el('li', {}, el('code', {}, pattern)));
      root.append(list);
    }

    if ((policy.deniedToAll || []).length > 0) {
      root.append(el('h3', {}, 'Endpoints allowed to no role (' + policy.deniedToAll.length + ')'));
      const list = el('ul', { class: 'plain' });
      for (const key of policy.deniedToAll) list.append(el('li', {}, el('code', {}, key)));
      root.append(list);
    }

    root.append(el('h3', {}, 'In-scope endpoints (' + policy.endpoints.length + ')'));
    const filter = el('input', { type: 'text', placeholder: 'Filter by endpoint or role…' });
    const tbody = el('tbody');
    const rows = [];
    for (const endpoint of policy.endpoints) {
      const pills = el('td');
      if (endpoint.allowedRoles.length === 0 && endpoint.unknownRoles.length === 0) {
        pills.append(el('span', { class: 'pill', text: 'none' }));
      } else {
        for (const role of endpoint.allowedRoles) pills.append(el('span', { class: 'pill on' }, role));
        for (const role of endpoint.unknownRoles) {
          pills.append(el('span', { class: 'pill unknown', text: '? ' + role }));
        }
      }
      const row = el(
        'tr',
        {},
        el('td', {}, el('code', {}, endpoint.key)),
        el('td', { class: 'num' }, String(endpoint.allowedRoles.length)),
        el('td', { class: 'num' }, String(endpoint.unknownRoles.length)),
        pills,
      );
      row.dataset.search = (
        endpoint.key +
        ' ' +
        endpoint.allowedRoles.join(' ') +
        ' ' +
        endpoint.unknownRoles.join(' ')
      ).toLowerCase();
      rows.push(row);
      tbody.append(row);
    }
    const table = el(
      'table',
      {},
      el(
        'thead',
        {},
        el(
          'tr',
          {},
          el('th', {}, 'Endpoint'),
          el('th', { class: 'num' }, 'Allowed'),
          el('th', { class: 'num' }, 'Unknown'),
          el('th', {}, 'Roles'),
        ),
      ),
      tbody,
    );
    filter.addEventListener('input', () => {
      const needle = filter.value.trim().toLowerCase();
      for (const row of rows) row.style.display = !needle || row.dataset.search.includes(needle) ? '' : 'none';
    });
    root.append(filter, el('div', { class: 'spacer' }), el('div', { class: 'matrix-wrap' }, table));
  }

  function renderCards(result) {
    const counts = result.counts || {};
    const cards = [
      ['Endpoints', result.endpointCount, ''],
      ['Tests', result.attempts.length, ''],
      ['Passed', counts.pass || 0, 'ok'],
      ['Findings', result.findings.length, result.findings.length ? 'bad' : 'ok'],
      ['Skipped', counts.skipped || 0, 'warn'],
      ['Unknown policy', counts.unknown || 0, counts.unknown ? 'warn' : ''],
      ['Errors', counts.error || 0, counts.error ? 'bad' : ''],
      ['Inconclusive', counts.inconclusive || 0, ''],
    ];
    const root = $('cards');
    root.textContent = '';
    for (const [key, value, kind] of cards) {
      root.append(
        el(
          'div',
          { class: 'card' },
          el('div', { class: 'k' }, key),
          el('div', { class: 'v' + (kind ? ' ' + kind : '') }, String(value)),
        ),
      );
    }
  }

  function reportLinks(result) {
    const wrap = $('reportLinks');
    wrap.textContent = '';
    if (!result.reports) return;
    if (result.reports.json) {
      wrap.append(
        el(
          'a',
          { href: '/api/run/' + encodeURIComponent(state.runId) + '/report.json', download: '' },
          'Download JSON',
        ),
      );
    }
    if (result.reports.html) {
      wrap.append(
        el(
          'a',
          { href: '/api/run/' + encodeURIComponent(state.runId) + '/report.html', download: '' },
          'Download HTML',
        ),
      );
    }
  }

  function formatBody(body) {
    if (body === undefined || body === null || body === '') return '(empty)';
    if (typeof body !== 'string') {
      try {
        return JSON.stringify(body, null, 2);
      } catch {
        return String(body);
      }
    }
    try {
      return JSON.stringify(JSON.parse(body), null, 2);
    } catch {
      return body;
    }
  }

  function showDetails(title, request, response, note) {
    $('detailsTitle').textContent = title;
    const root = $('detailsBody');
    root.textContent = '';

    if (request) {
      const section = el('section', {});
      section.append(el('h3', {}, 'Request'));
      section.append(el('div', { class: 'url' }, request.method + ' ' + request.url));
      section.append(el('h4', {}, 'Headers'));
      section.append(el('pre', {}, formatBody(request.headers)));
      section.append(el('h4', {}, 'Body'));
      section.append(el('pre', {}, formatBody(request.body)));
      root.append(section);
    }

    if (response) {
      const section = el('section', {});
      section.append(el('h3', {}, 'Response'));
      section.append(el('div', { class: 'url' }, 'HTTP ' + response.status));
      section.append(el('h4', {}, 'Headers'));
      section.append(el('pre', {}, formatBody(response.headers)));
      section.append(el('h4', {}, 'Body'));
      section.append(el('pre', {}, formatBody(response.body)));
      root.append(section);
    }

    if (!request && !response) {
      root.append(el('div', { class: 'empty', text: note || 'No request was sent for this test.' }));
    }

    $('detailsDialog').showModal();
  }

  function renderFindings(findings, totalTests) {
    const root = $('findingsSection');
    root.textContent = '';
    const panel = el('div', { class: 'panel' });
    if (!findings || findings.length === 0) {
      panel.append(
        el(
          'div',
          { class: 'good' },
          el('strong', {}, 'No access-control findings.'),
          el(
            'div',
            { style: 'margin-top:4px' },
            'All ' + totalTests + ' test(s) are listed below with their request and response evidence.',
          ),
        ),
      );
      root.append(panel);
      return;
    }

    panel.append(el('h3', {}, 'Findings (' + findings.length + ')'));
    const sorted = [...findings].sort(
      (a, b) =>
        (SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9) || a.endpoint.localeCompare(b.endpoint),
    );
    const tbody = el('tbody');
    for (const finding of sorted) {
      tbody.append(
        el(
          'tr',
          {},
          el('td', {}, el('span', { class: 'badge ' + finding.severity, text: finding.severity.toUpperCase() })),
          el('td', {}, finding.type),
          el('td', {}, el('code', {}, finding.endpoint)),
          el('td', {}, finding.actor + (finding.owner ? ' → ' + finding.owner : '')),
          el('td', { class: 'num' }, String(finding.status)),
          el(
            'td',
            { class: 'msg' },
            finding.message,
            el('div', { style: 'margin-top:6px' },
              el(
                'button',
                {
                  type: 'button',
                  class: 'chip',
                  onclick: () =>
                    showDetails(
                      finding.type + ' · ' + finding.actor,
                      finding.request,
                      finding.response,
                    ),
                },
                'View request / response',
              ),
            ),
          ),
        ),
      );
    }
    panel.append(
      el(
        'table',
        {},
        el(
          'thead',
          {},
          el(
            'tr',
            {},
            el('th', {}, 'Severity'),
            el('th', {}, 'Type'),
            el('th', {}, 'Endpoint'),
            el('th', {}, 'Actor'),
            el('th', { class: 'num' }, 'Status'),
            el('th', {}, 'Detail'),
          ),
        ),
        tbody,
      ),
    );
    root.append(panel);
  }

  function renderAttempts() {
    const result = state.result;
    const root = $('attempts');
    root.textContent = '';
    if (!result) return;

    const needle = $('attemptFilter').value.trim().toLowerCase();
    const outcome = $('outcomeFilter').value;
    const all = result.attempts || [];
    const rows = all
      .filter(attempt => outcome === 'all' || attempt.outcome === outcome)
      .filter(attempt => {
        if (!needle) return true;
        return (
          attempt.endpoint.toLowerCase().includes(needle) ||
          attempt.actor.toLowerCase().includes(needle) ||
          attempt.kind.toLowerCase().includes(needle) ||
          (attempt.bypass || '').toLowerCase().includes(needle) ||
          String(attempt.status ?? '').includes(needle) ||
          attempt.outcome.toLowerCase().includes(needle) ||
          (attempt.note || '').toLowerCase().includes(needle)
        );
      })
      .sort(
        (a, b) =>
          (OUTCOME_ORDER[a.outcome] ?? 9) - (OUTCOME_ORDER[b.outcome] ?? 9) ||
          a.actor.localeCompare(b.actor) ||
          a.endpoint.localeCompare(b.endpoint),
      );

    $('attemptSummary').textContent =
      rows.length +
      ' of ' +
      all.length +
      ' tests shown · ' +
      (result.counts.pass || 0) +
      ' pass · ' +
      (result.counts.skipped || 0) +
      ' skipped · ' +
      (result.counts.unknown || 0) +
      ' unknown · ' +
      result.findings.length +
      ' finding(s)';

    if (rows.length === 0) {
      root.append(el('div', { class: 'empty', text: 'No tests match this filter.' }));
      return;
    }

    const tbody = el('tbody');
    for (const attempt of rows) {
      const status = attempt.status !== undefined && attempt.status !== null ? String(attempt.status) : '—';
      const endpointCell = el('td', {}, el('code', {}, attempt.endpoint));
      if (attempt.note) endpointCell.append(el('div', { class: 'attempt-note', text: attempt.note }));
      if (attempt.error) endpointCell.append(el('div', { class: 'attempt-note', text: 'Error: ' + attempt.error }));

      const evidence = attempt.request || attempt.response
        ? el(
            'button',
            {
              type: 'button',
              class: 'chip',
              onclick: () =>
                showDetails(
                  attempt.kind.toUpperCase() + ' · ' + attempt.actor + ' · ' + attempt.endpoint,
                  attempt.request,
                  attempt.response,
                  attempt.note,
                ),
            },
            'View',
          )
        : el('span', { class: 'muted', text: 'No request sent' });

      tbody.append(
        el(
          'tr',
          {},
          el('td', {}, el('code', {}, attempt.actor)),
          el('td', {}, el('span', { class: 'badge kind', text: attempt.kind })),
          endpointCell,
          el(
            'td',
            {},
            attempt.expected,
            attempt.policySource
              ? el('div', { class: 'muted', text: 'via ' + attempt.policySource })
              : undefined,
            attempt.bypass
              ? el('div', { class: 'muted', text: 'bypass ' + attempt.bypass })
              : undefined,
          ),
          el('td', { class: 'num' }, status),
          el(
            'td',
            {},
            el('span', {
              class: 'badge outcome-' + attempt.outcome,
              text: attempt.outcome,
            }),
          ),
          el('td', {}, evidence),
        ),
      );
    }

    root.append(
      el(
        'div',
        { class: 'matrix-wrap' },
        el(
          'table',
          {},
          el(
            'thead',
            {},
            el(
              'tr',
              {},
              el('th', {}, 'Role'),
              el('th', {}, 'Test'),
              el('th', {}, 'Endpoint'),
              el('th', {}, 'Expected'),
              el('th', { class: 'num' }, 'Status'),
              el('th', {}, 'Outcome'),
              el('th', {}, 'Evidence'),
            ),
          ),
          tbody,
        ),
      ),
    );
  }

  function renderMatrix(result) {
    const root = $('matrix');
    root.textContent = '';
    const roles = result.roles || [];
    const rows = new Map();
    for (const attempt of result.attempts || []) {
      if (attempt.kind !== 'state' && attempt.kind !== 'bac') continue;
      const key = attempt.endpoint;
      const status =
        attempt.status !== undefined && attempt.status !== null
          ? String(attempt.status)
          : attempt.error
            ? 'err'
            : 'skip';
      const row = rows.get(key) || {};
      const previous = row[attempt.actor];
      if (previous === undefined || (previous === 'skip' && status !== 'skip')) {
        row[attempt.actor] = status;
      }
      rows.set(key, row);
    }
    if (rows.size === 0) {
      root.append(el('div', { class: 'empty', text: 'No state/deny attempts produced matrix data.' }));
      return;
    }
    const entries = [...rows.entries()].sort((a, b) => a[0].localeCompare(b[0]));
    const head = el('thead', {}, el('tr', {}, el('th', {}, 'Endpoint')));
    for (const role of roles) head.firstChild.append(el('th', {}, role));
    const tbody = el('tbody');
    for (const [key, row] of entries) {
      const tr = el('tr', {}, el('td', {}, el('code', {}, key)));
      for (const role of roles) {
        const value = row[role] === undefined ? '·' : row[role];
        let cls = 'skip';
        if (/^2\d\d$/.test(value)) cls = 'ok';
        else if (/^(401|403|404)$/.test(value)) cls = 'deny';
        else if (value === 'err') cls = 'err';
        tr.append(el('td', { class: cls }, value));
      }
      tbody.append(tr);
    }
    root.append(
      el(
        'div',
        { class: 'muted', style: 'margin-bottom:8px' },
        'HTTP status per role. skip = id unavailable, err = transport error.',
      ),
      el('div', { class: 'matrix-wrap' }, el('table', {}, head, tbody)),
    );
  }

  function renderLogs() {
    const logs = $('logs');
    logs.textContent = state.logs.join('\n');
    logs.scrollTop = logs.scrollHeight;
  }

  function switchTab(name) {
    const buttons = [...document.querySelectorAll('.tabs button')];
    for (const button of buttons) button.classList.toggle('active', button.dataset.tab === name);
    for (const tab of document.querySelectorAll('.tab')) {
      tab.classList.toggle('active', tab.id === 'tab-' + name);
    }
  }

  function renderResult(result) {
    state.result = result;
    $('resultEmpty').hidden = true;
    $('resultArea').hidden = false;
    $('resultMeta').textContent =
      result.target +
      ' · ' +
      result.startedAt +
      ' → ' +
      result.finishedAt +
      ' · ' +
      result.attempts.length +
      ' tests · ' +
      result.findings.length +
      ' finding(s)';
    renderCards(result);
    renderFindings(result.findings, result.attempts.length);
    renderAttempts();
    renderMatrix(result);
    reportLinks(result);
    switchTab('results');
  }

  function renderFailure(run) {
    setRunning(false);
    $('resultEmpty').hidden = true;
    $('resultArea').hidden = false;
    $('cards').textContent = '';
    $('resultMeta').textContent = 'Scan failed';
    $('findingsSection').textContent = '';
    $('findingsSection').append(
      el('div', { class: 'warning', text: 'Scan failed: ' + (run.error || 'unknown error') }),
      el('div', { class: 'muted', style: 'margin-top:8px' }, 'Open the Logs tab for the full progress trail.'),
    );
    $('attempts').textContent = '';
    $('matrix').textContent = '';
    $('reportLinks').textContent = '';
    switchTab('results');
  }

  async function poll() {
    if (!state.runId) return;
    const runId = state.runId;
    try {
      const run = await fetchJson('/api/run/' + encodeURIComponent(runId));
      if (state.runId !== runId) return;
      state.logs = run.logs || [];
      renderLogs();
      if (run.status === 'running') {
        setStatus('Running · ' + state.logs.length + ' log lines', 'running');
        $('resultMeta').textContent = 'Scan in progress…';
        state.timer = setTimeout(poll, 900);
        return;
      }
      state.timer = null;
      setRunning(false);
      if (run.status === 'failed') {
        setStatus('Scan failed', 'fail');
        renderFailure(run);
        return;
      }
      setStatus('Scan completed', 'ok');
      renderResult(run.result);
    } catch (error) {
      setStatus('Polling error', 'fail');
      state.timer = setTimeout(poll, 1500);
    }
  }

  async function startScan() {
    if (state.running) return;
    const config = currentConfig();
    if (!config) {
      alert('Choose a scan config first.');
      return;
    }

    const scope = $('scope').value;
    let only = [];
    if (scope === 'single') {
      const endpoint = $('singleEndpoint').value.trim();
      if (!endpoint) {
        alert('Choose an endpoint first.');
        return;
      }
      only = [endpoint];
    } else if (scope === 'custom') {
      only = $('customOnly')
        .value.split(/[\n,]+/)
        .map(value => value.trim())
        .filter(Boolean);
      if (only.length === 0) {
        alert('Add at least one endpoint filter, or switch to policy coverage.');
        return;
      }
    }

    const roles = [...document.querySelectorAll('#roles input:checked')].map(input => input.value);
    if (roles.length === 0) {
      alert('Select at least one role.');
      return;
    }

    const safe = $('safe').checked;
    const confirmWrites = $('confirmWrites').checked;
    if (!safe && !confirmWrites) {
      alert('Safe mode is off. Tick the confirmation checkbox in Advanced options first.');
      return;
    }
    const bypassWrites = $('bypassWrites').checked;
    if (bypassWrites && safe) {
      alert('Bypass write probes require safe mode off.');
      return;
    }

    const body = {
      config,
      safe,
      bola: $('bola').checked,
      bypass: $('bypass').checked || bypassWrites,
      bypassWrites,
      dryRun: $('dryRun').checked,
      confirmWrites,
      roles,
      only,
      outDir: $('outDir').value.trim(),
    };

    if (state.timer) clearTimeout(state.timer);
    state.logs = [];
    state.result = null;
    renderLogs();
    $('resultEmpty').hidden = true;
    $('resultArea').hidden = false;
    $('cards').textContent = '';
    $('resultMeta').textContent = 'Starting scan…';
    $('reportLinks').textContent = '';
    $('findingsSection').textContent = '';
    $('findingsSection').append(
      el('div', { class: 'panel muted', text: 'Scan in progress. Results and request/response evidence will appear here.' }),
    );
    $('attempts').textContent = '';
    $('attemptSummary').textContent = '';
    $('matrix').textContent = '';
    switchTab('results');
    setRunning(true);
    setStatus('Starting…', 'running');

    try {
      const response = await fetchJson('/api/scan', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      state.runId = response.id;
      poll();
    } catch (error) {
      setRunning(false);
      setStatus('Failed to start', 'fail');
      renderFailure({ status: 'failed', error: error.message, logs: [] });
    }
  }

  function findConfig(name) {
    return state.configs.find(cfg => cfg.name === name) || state.configs.find(cfg => cfg.name.includes(name));
  }

  async function chooseConfig(name) {
    const entry = findConfig(name);
    if (!entry) return false;
    if ($('config').value !== entry.path) {
      $('config').value = entry.path;
      await loadPolicy();
    }
    return true;
  }

  async function presetMatrix() {
    if (!(await chooseConfig('scan.matrix-read.config.yaml'))) {
      alert('Matrix read-only config not found.');
      return;
    }
    $('scope').value = 'coverage';
    $('bola').checked = false;
    $('bypass').checked = false;
    $('bypassWrites').checked = false;
    $('dryRun').checked = false;
    $('safe').checked = true;
    updateScope();
    updateWriteWarning();
    await startScan();
  }

  async function presetBola() {
    if (!(await chooseConfig('scan.matrix-read.config.yaml'))) {
      alert('Matrix read-only config not found.');
      return;
    }
    $('scope').value = 'single';
    $('singleEndpoint').value = 'GET /v1/workspaces/{workspaceId}/expenses/{expenseId}';
    $('bola').checked = true;
    $('bypass').checked = false;
    $('bypassWrites').checked = false;
    $('dryRun').checked = false;
    $('safe').checked = true;
    updateScope();
    updateWriteWarning();
    await startScan();
  }

  async function presetDry() {
    $('dryRun').checked = true;
    $('safe').checked = true;
    updateWriteWarning();
    await startScan();
  }

  function wireTabs() {
    const buttons = [...document.querySelectorAll('.tabs button')];
    for (const button of buttons) {
      button.addEventListener('click', () => switchTab(button.dataset.tab));
    }
  }

  $('scan').addEventListener('click', startScan);
  $('presetMatrix').addEventListener('click', presetMatrix);
  $('presetBola').addEventListener('click', presetBola);
  $('presetDry').addEventListener('click', presetDry);
  $('browsePolicy').addEventListener('click', () => {
    $('resultEmpty').hidden = true;
    $('resultArea').hidden = false;
    $('resultMeta').textContent = state.policy ? 'Policy — ' + state.policy.name : 'Policy';
    switchTab('policy');
  });
  $('refreshConfigs').addEventListener('click', loadConfigs);
  $('config').addEventListener('change', loadPolicy);
  $('scope').addEventListener('change', updateScope);
  $('safe').addEventListener('change', updateWriteWarning);
  $('bypassWrites').addEventListener('change', () => {
    if ($('bypassWrites').checked) {
      $('safe').checked = false;
      updateWriteWarning();
    }
  });
  $('attemptFilter').addEventListener('input', renderAttempts);
  $('outcomeFilter').addEventListener('change', renderAttempts);
  $('detailsClose').addEventListener('click', () => $('detailsDialog').close());
  $('detailsDialog').addEventListener('click', event => {
    if (event.target === $('detailsDialog')) $('detailsDialog').close();
  });

  wireTabs();
  updateScope();
  updateWriteWarning();
  loadConfigs();
})();
