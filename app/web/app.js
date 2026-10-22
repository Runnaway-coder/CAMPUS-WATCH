const $ = (id) => document.getElementById(id);
const state = {
  token: '', sessionGeneration: 0, incidents: [], selectedId: null, incidentPage: 0, incidentCursors: [null], incidentNextCursor: null, incidentHasMore: false, limit: 100,
  total: 0, stats: null, health: null, devices: [], devicePage: 0, deviceLimit: 50,
  deviceCursors: [null], deviceNextCursor: null, deviceHasMore: false,
  ws: null, reconnectTimer: null, reconnectDelay: 1000,
  pollTimer: null, refreshTimer: null, pendingAction: null, connected: false, refreshing: false,
  view: 'overview'
};
const loginDialog = $('loginDialog');
const tokenInput = $('operatorToken');
const pageCopy = {
  overview: ['Security overview', 'Observe authenticated telemetry, investigate evidence, and review controlled response actions.'],
  investigations: ['Investigations', 'Triage real detections with source provenance, evidence, history, and safe operator actions.'],
  response: ['Response center', 'Review actual persisted response state. Enforcement remains governed by server configuration.'],
  sensors: ['Sensors & data', 'Inspect collection health and connect an authorized telemetry source. No sample alerts are created.']
};
loginDialog.addEventListener('cancel', (event) => event.preventDefault());

function setMessage(text = '', error = false) {
  const node = $('message');
  if (!node) return;
  node.textContent = text;
  node.classList.toggle('error', error);
}
function setConnection(mode, text) {
  const node = $('connection');
  node.className = `status-pill ${mode}`;
  node.lastElementChild.textContent = text;
}
function showToast(text, kind = '') {
  const toast = $('toast');
  toast.textContent = text;
  toast.className = `toast ${kind}`;
  toast.hidden = false;
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => { toast.hidden = true; }, 5000);
}
function authHeaders(extra = {}) {
  return { ...extra, Authorization: `Bearer ${state.token}` };
}
async function api(path, options = {}) {
  if (!state.token) throw new DOMException('Session changed', 'AbortError');
  const generation = state.sessionGeneration;
  const headers = authHeaders(options.headers || {});
  if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const response = await fetch(path, { ...options, headers, cache: 'no-store' });
  if (generation !== state.sessionGeneration) throw new DOMException('Session changed', 'AbortError');
  if (response.status === 401) {
    clearSession();
    showLogin('Your operator session expired. Sign in again.');
    throw new Error('Operator session expired');
  }
  const body = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) throw new Error(body?.detail || `Request failed (${response.status})`);
  if (Array.isArray(body) && path.startsWith('/api/incidents?')) {
    body.pageTotal = Number(response.headers.get('X-Total-Count') || body.length);
    body.pageHasMore = response.headers.get('X-Has-More') === 'true';
    body.pageNextCursor = response.headers.get('X-Next-Cursor') || null;
  }
  return body;
}
function setView(view, focus = false) {
  if (!pageCopy[view]) return;
  state.view = view;
  document.querySelectorAll('[data-view-panel]').forEach((panel) => {
    panel.hidden = panel.dataset.viewPanel !== view;
  });
  document.querySelectorAll('[data-view]').forEach((button) => {
    const active = button.dataset.view === view;
    button.classList.toggle('active', active);
    if (active) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  });
  $('pageTitle').textContent = pageCopy[view][0];
  $('pageSubtitle').textContent = pageCopy[view][1];
  if (focus) $('pageTitle').focus({preventScroll: true});
}
function showLogin(message = '') {
  $('loginError').textContent = message;
  $('signOut').hidden = true;
  replayLoginIntro();
  if (!loginDialog.open) loginDialog.showModal();
  window.setTimeout(() => tokenInput.focus(), 0);
}
function replayLoginIntro() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    loginDialog.classList.remove('intro-active');
    return;
  }
  loginDialog.classList.remove('intro-active');
  void loginDialog.offsetWidth;
  loginDialog.classList.add('intro-active');
}
function clearSession() {
  state.sessionGeneration += 1;
  state.token = '';
  state.connected = false;
  state.stats = null;
  state.health = null;
  state.devices = [];
  state.devicePage = 0;
  state.deviceCursors = [null];
  state.deviceNextCursor = null;
  state.deviceHasMore = false;
  state.incidents = [];
  state.selectedId = null;
  state.incidentPage = 0;
  state.incidentCursors = [null];
  state.incidentNextCursor = null;
  state.incidentHasMore = false;
  state.total = 0;
  state.pendingAction = null;
  state.refreshing = false;
  closeSocket();
  window.clearTimeout(state.refreshTimer);
  window.clearInterval(state.pollTimer);
  state.refreshTimer = null;
  state.pollTimer = null;
  if ($('confirmDialog').open) $('confirmDialog').close();
  $('incidentRows').replaceChildren(emptyRow('Sign in to load operational data.', 6));
  $('responseRows').replaceChildren(emptyRow('Sign in to load response actions.', 6));
  $('activityFeed').replaceChildren(emptyMessage('Sign in to load recent incidents.'));
  $('detailTitle').textContent = 'Select an incident';
  $('detailBody').replaceChildren();
  ['metricTotal', 'metricActive', 'metricHigh', 'metricApplied', 'responseApplied', 'responsePending', 'responseFailed', 'responseExpiring', 'navIncidentCount', 'localSensorCount'].forEach((id) => { $(id).textContent = '—'; });
  ['refresh', 'export', 'statusFilter', 'severityFilter', 'incidentSearch', 'previousPage', 'nextPage', 'copyEndpoint', 'copyExample', 'endpointPrevious', 'endpointNext'].forEach((id) => { $(id).disabled = true; });
  $('healthPanel').replaceChildren(Object.assign(document.createElement('span'), {textContent: 'Waiting for authenticated connection…'}));
  $('sensorCards').replaceChildren(emptyMessage('Sign in to inspect configured sensors.'));
  $('endpointDevices').replaceChildren(emptyMessage('Sign in to load managed endpoint inventory.'));
  $('pipelineMetrics').replaceChildren();
  $('pipelineSummary').replaceChildren();
  $('workflowSteps').replaceChildren();
  $('severityBars').replaceChildren();
  $('firewallMode').textContent = 'Not connected';
  $('sensorCoverage').textContent = 'Not connected';
  $('pipelineState').textContent = 'Not connected';
  $('lastUpdated').textContent = 'Not connected';
  $('organization').textContent = 'Organization';
  $('endpointCount').textContent = '—';
  $('endpointPageLabel').textContent = 'Page 1';
  $('eventEndpoint').textContent = '—';
  $('incidentRows').setAttribute('aria-busy', 'false');
  setMessage('');
  setConnection('offline', 'Offline');
  setView('overview');
}
function emptyMessage(text) {
  const node = document.createElement('p');
  node.className = 'empty-card';
  node.textContent = text;
  return node;
}
function emptyRow(text, columns) {
  const row = document.createElement('tr');
  const cell = document.createElement('td');
  cell.colSpan = columns;
  cell.className = 'empty';
  cell.textContent = text;
  row.append(cell);
  return row;
}
function makeElement(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function formatTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}
function formatRelative(value) {
  const timestamp = Date.parse(value || '');
  if (!Number.isFinite(timestamp)) return 'Time unavailable';
  const minutes = Math.max(0, Math.floor((Date.now() - timestamp) / 60000));
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}
function setDetailItem(parent, label, value) {
  const item = makeElement('div', 'detail-item');
  item.append(makeElement('span', '', label), makeElement('strong', '', value == null || value === '' ? '—' : String(value)));
  parent.append(item);
}
function openInvestigation(id) {
  setView('investigations');
  openIncident(id);
}
function filteredIncidents() {
  const severity = $('severityFilter').value;
  const query = $('incidentSearch').value.trim().toLowerCase();
  return state.incidents.filter((incident) => {
    if (severity && incident.severity !== severity) return false;
    if (!query) return true;
    return [incident.id, incident.event_id, incident.title, incident.rule_id, incident.source_ip,
      incident.actor_mac, incident.sensor_id, incident.source_type, incident.evidence, incident.target, incident.action]
      .some((value) => String(value ?? '').toLowerCase().includes(query));
  });
}
function renderIncidents() {
  const body = $('incidentRows');
  body.replaceChildren();
  const rows = filteredIncidents();
  if (!state.incidents.length) {
    body.append(emptyRow('No incidents have been persisted by a configured source in this instance. This is not evidence that the network is clean. Open Sensors & data to onboard an authorized source.', 6));
  } else if (!rows.length) {
    body.append(emptyRow('No incidents on this page match the selected filters. Clear filters or inspect another page.', 6));
  } else {
    for (const incident of rows) {
      const row = makeElement('tr');
      row.tabIndex = 0;
      row.dataset.incidentId = String(incident.id);
      row.setAttribute('aria-label', `Open incident ${incident.id}, ${incident.severity}, ${incident.rule_id}, ${incident.status}`);
      const idCell = makeElement('td');
      const open = makeElement('button', 'incident-link', `INC-${String(incident.id).padStart(5, '0')}`);
      open.type = 'button';
      open.dataset.incidentId = String(incident.id);
      open.setAttribute('aria-label', `Investigate incident ${incident.id}`);
      idCell.append(open);
      row.append(idCell);
      const severityCell = makeElement('td');
      const badge = makeElement('span', `badge sev-${String(incident.severity || '').toLowerCase()}`, incident.severity || 'UNKNOWN');
      severityCell.append(badge);
      row.append(severityCell);
      const detection = makeElement('td');
      detection.append(makeElement('strong', 'table-title', incident.title || incident.rule_id || 'Untitled signal'));
      detection.append(makeElement('span', 'table-subtitle mono', incident.rule_id || 'Unknown rule'));
      row.append(detection);
      row.append(makeElement('td', 'mono entity-cell', incident.source_ip || incident.actor_mac || 'Unattributed'));
      const status = makeElement('td', `status-${String(incident.status || '').toLowerCase()}`, incident.status || 'UNKNOWN');
      row.append(status, makeElement('td', 'mono time-cell', formatRelative(incident.observed_at || incident.created_at)));
      body.append(row);
    }
  }
  setMessage(`${rows.length} shown from ${state.incidents.length} incident(s) on this page.`);
}
async function openIncident(id) {
  const generation = state.sessionGeneration;
  state.selectedId = Number(id);
  $('detailTitle').textContent = `INC-${String(id).padStart(5, '0')}`;
  $('detailHint').textContent = 'Loading persisted incident evidence and audit history…';
  $('detailBody').replaceChildren(makeElement('p', 'empty-card', 'Loading investigation…'));
  try {
    const [incident, audit] = await Promise.all([
      api(`/api/incidents/${encodeURIComponent(id)}`),
      api(`/api/incidents/${encodeURIComponent(id)}/audit`)
    ]);
    if (generation !== state.sessionGeneration || Number(id) !== state.selectedId) return;
    $('detailTitle').textContent = `INC-${String(incident.id).padStart(5, '0')} · ${incident.title}`;
    $('detailHint').textContent = 'Investigation context is derived from the persisted event and operator audit records.';
    const detail = $('detailBody');
    detail.replaceChildren();
    const header = makeElement('div', 'detail-status-row');
    header.append(makeElement('span', `badge sev-${String(incident.severity || '').toLowerCase()}`, incident.severity || 'UNKNOWN'));
    header.append(makeElement('span', `status-chip status-${String(incident.status || '').toLowerCase()}`, incident.status || 'UNKNOWN'));
    detail.append(header);
    const grid = makeElement('div', 'detail-grid');
    for (const [label, value] of Object.entries({
      'Source IP': incident.source_ip,
      'Actor MAC': incident.actor_mac,
      Target: incident.target,
      Sensor: incident.sensor_id,
      'Source type': incident.source_type,
      'Event ID': incident.event_id,
      'Observed at': formatTime(incident.observed_at),
      Confidence: `${Math.round((incident.confidence || 0) * 100)}%`,
      'Response eligible': incident.response_eligible ? 'Yes — still requires operator decision' : 'No automated network response',
      'Current action': incident.action,
      'Action expiry': formatTime(incident.action_expires_at)
    })) setDetailItem(grid, label, value);
    detail.append(grid);
    const evidence = makeElement('section', 'evidence-section');
    evidence.append(makeElement('h3', '', 'Observed evidence'));
    evidence.append(makeElement('p', 'evidence-block', incident.evidence || 'No evidence text was persisted for this incident.'));
    detail.append(evidence);
    const actions = makeElement('div', 'detail-actions');
    if (incident.status === 'OPEN') actions.append(actionButton('acknowledge', 'Acknowledge', 'secondary'));
    if (incident.status !== 'CLOSED') actions.append(actionButton('close', 'Close incident', 'secondary'));
    if (incident.source_ip) {
      const enforcementDisabled = !state.health || ['disabled', 'unavailable', 'failed'].includes(String(state.health.firewall?.state || '').toLowerCase());
      const block = actionButton('block', 'Block source IP', 'danger');
      const unblock = actionButton('unblock', 'Remove IP block', 'secondary');
      if (enforcementDisabled) {
        block.disabled = true;
        unblock.disabled = true;
        block.title = 'Network enforcement is disabled or unavailable in this server configuration.';
        unblock.title = block.title;
      }
      actions.append(block, unblock);
    }
    if (actions.childElementCount) detail.append(actions);
    if (incident.source_ip) {
      const networkNote = makeElement('p', 'note');
      networkNote.textContent = state.health?.firewall?.state === 'disabled'
        ? 'Firewall enforcement is disabled in this instance; block and unblock controls are unavailable.'
        : 'Network actions change enforcement for the source IP and require explicit confirmation.';
      detail.append(networkNote);
    }
    const timeline = makeElement('section', 'timeline-section');
    timeline.append(makeElement('h3', '', 'Audit timeline'));
    if (audit.length) {
      const list = makeElement('ol', 'audit-list');
      for (const entry of audit) {
        const item = makeElement('li', 'timeline-entry');
        item.append(makeElement('time', 'timeline-time', formatTime(entry.created_at)));
        item.append(makeElement('span', 'timeline-event', entry.event));
        item.append(makeElement('small', 'timeline-actor', `Actor: ${entry.actor}`));
        list.append(item);
      }
      timeline.append(list);
    } else timeline.append(makeElement('p', 'empty-card', 'No operator or system audit entries are recorded yet.'));
    detail.append(timeline);
    for (const row of $('incidentRows').querySelectorAll('tr[data-incident-id]')) {
      row.setAttribute('aria-current', row.dataset.incidentId === String(id) ? 'true' : 'false');
    }
  } catch (error) {
    if (error.name !== 'AbortError') {
      $('detailHint').textContent = 'Incident detail could not be loaded.';
      $('detailBody').replaceChildren(makeElement('p', 'message error', error.message));
    }
  }
}
function actionButton(action, label, style) {
  const button = makeElement('button', `button ${style}`, label);
  button.type = 'button';
  button.dataset.action = action;
  button.dataset.incidentId = String(state.selectedId);
  return button;
}
function renderSeverity() {
  const root = $('severityBars');
  root.replaceChildren();
  const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const counts = Object.fromEntries(levels.map((level) => [level, 0]));
  for (const incident of state.incidents) if (Object.hasOwn(counts, incident.severity)) counts[incident.severity] += 1;
  const max = Math.max(1, ...Object.values(counts));
  if (!state.incidents.length) {
    root.append(makeElement('p', 'empty-card', 'No persisted detections to visualize yet. Connect a source to populate this panel with real data.'));
    return;
  }
  for (const level of levels) {
    const row = makeElement('div', 'severity-row');
    const label = makeElement('span', 'severity-label', level);
    const track = makeElement('div', 'severity-track');
    track.setAttribute('aria-hidden', 'true');
    const bar = makeElement('span', `severity-fill sev-fill-${level.toLowerCase()}`);
    bar.style.width = `${counts[level] / max * 100}%`;
    track.append(bar);
    const count = makeElement('strong', 'severity-count', String(counts[level]));
    row.append(label, track, count);
    root.append(row);
  }
}
function renderActivity() {
  const root = $('activityFeed');
  root.replaceChildren();
  if (!state.incidents.length) {
    root.append(makeElement('p', 'empty-card', 'No persisted detections yet. Once a configured sensor submits an event that matches a detector rule, it will appear here.'));
    return;
  }
  for (const incident of state.incidents.slice(0, 5)) {
    const item = makeElement('button', 'activity-item');
    item.type = 'button';
    item.dataset.incidentId = String(incident.id);
    item.append(makeElement('span', `activity-marker sev-${String(incident.severity || '').toLowerCase()}`, ''));
    const copy = makeElement('span', 'activity-copy');
    copy.append(makeElement('strong', '', incident.title || incident.rule_id), makeElement('small', '', `${incident.rule_id} · ${incident.source_ip || incident.actor_mac || 'Unattributed'}`));
    item.append(copy, makeElement('time', 'activity-time', formatRelative(incident.observed_at || incident.created_at)));
    root.append(item);
  }
}
function renderWorkflow() {
  const root = $('workflowSteps');
  root.replaceChildren();
  const pipeline = state.health?.pipeline || {};
  const sensors = state.health?.sensors || [];
  const endpoints = state.devices || [];
  const coverage = state.health?.source_summary || {};
  const onlineEndpoints = Number(coverage.endpoint_devices_online || 0);
  const expectedEndpoints = Number(coverage.endpoint_agents_expected || 0);
  const configuredSources = Number(coverage.configured || 0);
  const localRunning = sensors.some((sensor) => sensor.state === 'running');
  const sourceDetail = sensors.length ? `${sensors.length} local adapter(s) configured`
    : expectedEndpoints ? `${onlineEndpoints}/${expectedEndpoints} configured Windows agent(s) online`
      : configuredSources ? `${configuredSources} remote source identity(ies) configured · liveness not reported`
        : 'No source configured';
  const steps = [
    {title: 'Connect authorized source', detail: sourceDetail, state: localRunning || onlineEndpoints > 0 ? 'live' : configuredSources ? 'attention' : 'waiting'},
    {title: 'Validate & queue event', detail: pipeline.state === 'running' ? `${pipeline.queue_depth || 0} queued · ${pipeline.queue_capacity || 0} capacity` : 'Pipeline is not running', state: pipeline.state === 'running' ? 'live' : 'attention'},
    {title: 'Evaluate detection rules', detail: `${state.stats?.total ?? '—'} persisted incident(s)`, state: Number(state.stats?.total || 0) ? 'live' : 'waiting'},
    {title: 'Investigate & triage', detail: `${state.stats?.active ?? '—'} active incident(s)`, state: Number(state.stats?.active || 0) ? 'attention' : 'waiting'},
    {title: 'Review response & audit', detail: `${state.stats?.applied ?? '—'} action(s) recorded as applied`, state: Number(state.stats?.applied || 0) ? 'live' : 'waiting'}
  ];
  for (const [index, step] of steps.entries()) {
    const item = makeElement('li', `workflow-step ${step.state}`);
    item.append(makeElement('span', 'workflow-index', String(index + 1).padStart(2, '0')));
    const copy = makeElement('span', 'workflow-copy');
    copy.append(makeElement('strong', '', step.title), makeElement('small', '', step.detail));
    item.append(copy, makeElement('span', 'workflow-state', step.state === 'live' ? 'ACTIVE' : step.state === 'attention' ? 'REVIEW' : 'WAITING'));
    root.append(item);
  }
}
function renderHealth(health) {
  const panel = $('healthPanel');
  panel.replaceChildren();
  const status = String(health.status || 'unknown');
  const stateText = status === 'ok' ? 'SERVICE HEALTHY' : status === 'no-source' ? 'NO SOURCE CONFIGURED' : 'SERVICE DEGRADED';
  const stateLabel = makeElement('strong', `system-state ${status === 'ok' ? 'good' : 'warn'}`, stateText);
  const chips = makeElement('div', 'health-grid');
  const sources = [{name: 'Pipeline', state: health.pipeline?.state || 'unknown'}, ...(health.sensors || []).map((sensor) => ({name: sensor.name, state: sensor.state})), {name: 'Firewall', state: health.firewall?.state || 'unknown'}];
  const coverage = health.source_summary || {};
  sources.push({name: 'Configured sources', state: coverage.configured ? `${coverage.configured} configured` : 'none'});
  if (coverage.endpoint_agents_expected) {
    sources.push({name: 'Windows agents', state: `${coverage.endpoint_devices_online}/${coverage.endpoint_agents_expected} online`});
  }
  for (const source of sources) {
    const bad = ['failed', 'degraded', 'unavailable'].includes(String(source.state).toLowerCase());
    const chip = makeElement('span', `health-chip ${bad ? 'bad' : ''}`, `${source.name}: ${source.state}`);
    chips.append(chip);
  }
  panel.append(stateLabel, chips);
  const pipeline = health.pipeline || {};
  $('pipelineSummary').replaceChildren(
    makeElement('span', '', `Queue ${pipeline.queue_depth ?? 0}/${pipeline.queue_capacity ?? 0}`),
    makeElement('span', '', `${pipeline.processed ?? 0} processed`),
    makeElement('span', Number(pipeline.failed || 0) ? 'warn-text' : '', `${pipeline.failed ?? 0} failed`)
  );
}
function renderSensors(health) {
  const root = $('sensorCards');
  root.replaceChildren();
  const sensors = health.sensors || [];
  $('localSensorCount').textContent = `${sensors.length} local adapter${sensors.length === 1 ? '' : 's'}`;
  $('sensorCoverage').textContent = sensors.length ? `${sensors.filter((sensor) => sensor.state === 'running').length}/${sensors.length} local adapters running` : 'No local sensor configured';
  if (!sensors.length) {
    const empty = makeElement('div', 'sensor-empty');
    empty.append(makeElement('strong', '', 'No local sensor process is attached to this instance.'), makeElement('p', 'muted', 'Windows agents that authenticate are inventoried in the managed-endpoints panel below. Other authorized sources may send normalized events through the authenticated ingestion API.'));
    root.append(empty);
  }
  for (const sensor of sensors) {
    const card = makeElement('article', 'sensor-card');
    const header = makeElement('div', 'sensor-card-head');
    header.append(makeElement('strong', '', sensor.name || 'Unnamed sensor'), makeElement('span', `sensor-state ${['failed', 'degraded'].includes(sensor.state) ? 'bad' : ''}`, String(sensor.state || 'unknown').toUpperCase()));
    card.append(header, makeElement('p', 'muted', sensor.detail || 'No additional status detail.'));
    if (sensor.interface) setDetailItem(card, 'Interface', sensor.interface);
    const metrics = makeElement('div', 'sensor-counters');
    for (const [label, key] of [['Accepted', 'events_accepted'], ['Dropped', 'events_dropped'], ['Failed', 'events_failed'], ['Packets', 'packets_seen']]) {
      if (sensor[key] !== undefined) metrics.append(makeElement('span', '', `${label} ${sensor[key]}`));
    }
    if (metrics.childElementCount) card.append(metrics);
    if (sensor.last_error) card.append(makeElement('p', 'warn-text', `Last error: ${sensor.last_error}`));
    root.append(card);
  }
  const endpoint = `${location.origin}/api/v1/events`;
  $('eventEndpoint').textContent = endpoint;
  $('copyEndpoint').disabled = false;
  $('copyExample').disabled = false;
  const pipeline = health.pipeline || {};
  $('pipelineState').textContent = String(pipeline.state || 'unknown').toUpperCase();
  const metrics = $('pipelineMetrics');
  metrics.replaceChildren();
  const fields = [
    ['Queue depth', `${pipeline.queue_depth ?? 0} / ${pipeline.queue_capacity ?? 0}`],
    ['Accepted', pipeline.accepted ?? 0], ['Processed', pipeline.processed ?? 0],
    ['Detections', pipeline.detections ?? 0], ['Duplicates', pipeline.duplicate ?? 0],
    ['Retries', pipeline.processing_retries ?? 0], ['Failed', pipeline.failed ?? 0]
  ];
  for (const [label, value] of fields) {
    const item = makeElement('div', 'pipeline-metric');
    item.append(makeElement('span', '', label), makeElement('strong', '', String(value)));
    metrics.append(item);
  }
}
function renderEndpointDevices() {
  const root = $('endpointDevices');
  root.replaceChildren();
  const devices = state.devices || [];
  const online = devices.filter((device) => device.status === 'online').length;
  $('endpointCount').textContent = `${online} online · ${devices.length} on page`;
  $('endpointPageLabel').textContent = `Page ${state.devicePage + 1} · ${devices.length} device${devices.length === 1 ? '' : 's'} shown`;
  $('endpointPrevious').disabled = state.devicePage === 0 || state.refreshing;
  $('endpointNext').disabled = !state.deviceHasMore || state.refreshing;
  if (!devices.length) {
    root.append(emptyMessage(state.devicePage ? 'No devices are available on this page. Use Previous to return to the earlier page.' : 'No authorized Windows endpoint has checked in yet. Provision a unique sensor identity, install the agent on an approved device, and wait for its first heartbeat. This empty inventory does not imply the environment is protected.'));
    return;
  }
  for (const device of devices) {
    const card = makeElement('article', 'endpoint-device-card');
    card.setAttribute('role', 'listitem');
    const head = makeElement('div', 'endpoint-device-head');
    head.append(makeElement('strong', '', device.hostname || 'Unnamed Windows device'));
    const onlineNow = device.status === 'online';
    head.append(makeElement('span', `sensor-state ${onlineNow ? '' : 'bad'}`, onlineNow ? 'ONLINE' : 'OFFLINE'));
    card.append(head);
    const detail = makeElement('dl', 'endpoint-device-details');
    for (const [label, value] of [
      ['Platform', `${device.platform || 'unknown'} · ${device.os_version || 'OS version unavailable'}`],
      ['Agent', device.agent_version || 'Unknown version'],
      ['Sensor identity', device.sensor_id || 'Unavailable'],
      ['First seen', formatTime(device.first_seen)],
      ['Last heartbeat', `${formatRelative(device.last_seen)} (${formatTime(device.last_seen)})`]
    ]) {
      const row = makeElement('div', 'endpoint-device-field');
      row.append(makeElement('dt', '', label), makeElement('dd', '', value));
      detail.append(row);
    }
    card.append(detail);
    root.append(card);
  }
}
function renderResponse(incidents) {
  const actions = incidents.filter((incident) => incident.action && incident.action !== 'Observed');
  const rows = {
    applied: actions.filter((incident) => String(incident.action).startsWith('APPLIED:')),
    pending: actions.filter((incident) => String(incident.action).startsWith('PENDING|')),
    failed: actions.filter((incident) => /^(FAILED|REJECTED|EXPIRED|CANCELLED|DISABLED):/.test(String(incident.action))),
    expiring: actions.filter((incident) => incident.action_operation === 'block' && Number.isFinite(Date.parse(incident.action_expires_at || '')) && Date.parse(incident.action_expires_at) > Date.now())
  };
  $('responseApplied').textContent = rows.applied.length;
  $('responsePending').textContent = rows.pending.length;
  $('responseFailed').textContent = rows.failed.length;
  $('responseExpiring').textContent = rows.expiring.length;
  const firewall = state.health?.firewall || {};
  const firewallState = String(firewall.state || 'unknown');
  const mode = $('firewallMode');
  mode.textContent = firewallState.toLowerCase() === 'disabled' ? 'Enforcement disabled by server' : `Firewall ${firewallState}`;
  mode.classList.toggle('warn', firewallState.toLowerCase() === 'disabled' || firewallState.toLowerCase() === 'degraded');
  const body = $('responseRows');
  body.replaceChildren();
  if (!actions.length) {
    body.append(emptyRow('No response actions are recorded on this server result page. No action is implied by detection alone.', 6));
    return;
  }
  for (const incident of actions) {
    const row = makeElement('tr');
    const idCell = makeElement('td');
    const open = makeElement('button', 'incident-link', `INC-${String(incident.id).padStart(5, '0')}`);
    open.type = 'button';
    open.dataset.incidentId = String(incident.id);
    idCell.append(open);
    row.append(idCell, makeElement('td', 'mono', incident.source_ip || incident.actor_mac || 'Unattributed'), makeElement('td', 'action-state-cell', incident.action), makeElement('td', '', incident.action_actor || '—'), makeElement('td', 'mono', formatTime(incident.action_expires_at)), makeElement('td', 'mono', formatTime(incident.updated_at)));
    body.append(row);
  }
}
function renderOverview() {
  const stats = state.stats || {};
  $('metricTotal').textContent = String(stats.total ?? '—');
  $('metricActive').textContent = String(stats.active ?? '—');
  $('metricHigh').textContent = String(stats.high ?? '—');
  $('metricApplied').textContent = String(stats.applied ?? '—');
  $('navIncidentCount').textContent = String(stats.active ?? 0);
  renderSeverity();
  renderActivity();
  renderWorkflow();
  if (state.health) renderHealth(state.health);
}
function renderAll() {
  renderOverview();
  renderIncidents();
  if (state.health) {
    renderSensors(state.health);
    renderEndpointDevices();
    renderResponse(state.incidents);
  }
}
async function refreshData({quiet = false} = {}) {
  if (!state.token || state.refreshing) return;
  state.refreshing = true;
  const generation = state.sessionGeneration;
  $('endpointDevices').setAttribute('aria-busy', 'true');
  $('endpointPrevious').disabled = true;
  $('endpointNext').disabled = true;
  if (!state.health) $('endpointDevices').replaceChildren(emptyMessage('Loading authorized endpoint inventory…'));
  if (!quiet) {
    $('refresh').disabled = true;
    $('incidentRows').setAttribute('aria-busy', 'true');
    setMessage('Loading current telemetry…');
  }
  try {
    const query = new URLSearchParams({limit: String(state.limit)});
    const incidentCursor = state.incidentCursors[state.incidentPage];
    if (incidentCursor) query.set('cursor', incidentCursor);
    const filter = $('statusFilter').value;
    if (filter) query.set('status', filter);
    const deviceQuery = new URLSearchParams({limit: String(state.deviceLimit)});
    const deviceCursor = state.deviceCursors[state.devicePage];
    if (deviceCursor) deviceQuery.set('cursor', deviceCursor);
    const [incidents, stats, health, inventory] = await Promise.all([
      api(`/api/incidents?${query}`), api('/api/stats'), api('/api/health'), api(`/api/devices?${deviceQuery}`)
    ]);
    if (generation !== state.sessionGeneration) return;
    state.incidents = incidents;
    state.total = Number.isFinite(incidents.pageTotal) ? incidents.pageTotal : stats.total;
    state.incidentNextCursor = incidents.pageNextCursor;
    state.incidentHasMore = Boolean(incidents.pageHasMore && state.incidentNextCursor);
    state.stats = stats;
    state.health = health;
    state.devices = Array.isArray(inventory?.devices) ? inventory.devices : [];
    state.deviceNextCursor = inventory?.next_cursor || null;
    state.deviceHasMore = Boolean(inventory?.has_more && state.deviceNextCursor);
    $('organization').textContent = health.organization || 'Organization';
    renderAll();
    $('pageLabel').textContent = `Page ${state.incidentPage + 1} · ${incidents.length} loaded · ${state.total} in status filter`;
    $('previousPage').disabled = state.incidentPage <= 0;
    $('nextPage').disabled = !state.incidentHasMore;
    $('refresh').disabled = false;
    $('export').disabled = false;
    $('statusFilter').disabled = false;
    $('severityFilter').disabled = false;
    $('incidentSearch').disabled = false;
    $('lastUpdated').textContent = `Updated ${new Date().toLocaleTimeString()}`;
    $('incidentRows').setAttribute('aria-busy', 'false');
    if (state.selectedId && incidents.some((incident) => incident.id === state.selectedId)) await openIncident(state.selectedId);
    if (!quiet) setMessage(`${filteredIncidents().length} shown from ${incidents.length} incident(s) on this page.`);
  } catch (error) {
    $('incidentRows').setAttribute('aria-busy', 'false');
    $('refresh').disabled = false;
    if (state.token && error.name !== 'AbortError') {
      if (!state.health) $('endpointDevices').replaceChildren(emptyMessage('Unable to load authorized endpoint inventory. Use Refresh to retry.'));
      setMessage(error.message, true);
      if (!quiet) showToast(`Unable to refresh: ${error.message}`, 'error');
    }
  } finally {
    state.refreshing = false;
    $('endpointDevices').setAttribute('aria-busy', 'false');
    $('endpointPrevious').disabled = !state.token || state.devicePage === 0;
    $('endpointNext').disabled = !state.token || !state.deviceHasMore;
  }
}
function scheduleRefresh() {
  window.clearTimeout(state.refreshTimer);
  state.refreshTimer = window.setTimeout(() => {
    state.refreshTimer = null;
    refreshData({quiet: true});
  }, 250);
}
function startPolling() {
  window.clearInterval(state.pollTimer);
  state.pollTimer = window.setInterval(() => {
    if (document.visibilityState === 'visible') refreshData({quiet: true});
  }, 15000);
}
async function connectSocket() {
  if (!state.token) return;
  const generation = state.sessionGeneration;
  try {
    const {ticket} = await api('/api/ws-ticket', {method: 'POST'});
    if (!state.token || generation !== state.sessionGeneration) return;
    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${protocol}//${location.host}/ws?ticket=${encodeURIComponent(ticket)}`);
    state.ws = ws;
    ws.onopen = () => {
      if (generation !== state.sessionGeneration) { ws.close(); return; }
      state.connected = true;
      state.reconnectDelay = 1000;
      setConnection('online', 'Live');
    };
    ws.onmessage = (message) => {
      if (generation !== state.sessionGeneration || !state.token) return;
      try {
        const payload = JSON.parse(message.data);
        if (payload.type === 'incident.created' || payload.type === 'incident.updated') {
          showToast(`${payload.type === 'incident.created' ? 'New' : 'Updated'} incident: ${payload.incident.rule_id}`, 'success');
          scheduleRefresh();
        }
      } catch { /* Ignore malformed messages; authenticated refresh remains available. */ }
    };
    ws.onerror = () => { if (generation === state.sessionGeneration) setConnection('degraded', 'Reconnecting'); };
    ws.onclose = () => {
      if (generation !== state.sessionGeneration) return;
      state.connected = false;
      setConnection('degraded', 'Reconnecting');
      if (state.token) scheduleReconnect();
    };
  } catch {
    if (state.token && generation === state.sessionGeneration) {
      setConnection('degraded', 'Retrying');
      scheduleReconnect();
    }
  }
}
function scheduleReconnect() {
  if (state.reconnectTimer || !state.token) return;
  setConnection('degraded', 'Reconnecting');
  const delay = state.reconnectDelay;
  state.reconnectDelay = Math.min(state.reconnectDelay * 2, 30000);
  state.reconnectTimer = window.setTimeout(() => {
    state.reconnectTimer = null;
    connectSocket();
  }, delay);
}
function closeSocket() {
  if (state.reconnectTimer) window.clearTimeout(state.reconnectTimer);
  state.reconnectTimer = null;
  if (state.ws) {
    state.ws.onclose = null;
    state.ws.close();
    state.ws = null;
  }
}
async function exportData() {
  try {
    const data = await api('/api/incidents/export');
    const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `campuswatch-incidents-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (data.truncated) showToast(`Export contains ${data.count} of ${data.total} incidents. Use the cursor-paginated API for complete retrieval.`, 'error');
    else showToast(`Exported ${data.count} incident(s).`, 'success');
  } catch (error) { showToast(error.message, 'error'); }
}
async function doAction(action, id) {
  const labels = {
    block: 'Block the attributed source IP using the configured adapter?',
    unblock: 'Remove all CampusWatch blocks for this source IP across active and pending incidents?',
    close: 'Close this incident?',
    acknowledge: 'Acknowledge this incident?'
  };
  if (action === 'block' || action === 'unblock') {
    $('confirmTitle').textContent = action === 'block' ? 'Block source address' : 'Remove source block';
    $('confirmText').textContent = `${labels[action]} Review source attribution and current firewall mode before continuing. This action is audited.`;
    $('acceptConfirm').textContent = action === 'block' ? 'Block source IP' : 'Remove IP block';
    $('confirmDialog').showModal();
    state.pendingAction = {action, id};
    return;
  }
  await performAction(action, id);
}
async function performAction(action, id) {
  try {
    const result = await api(`/api/incidents/${encodeURIComponent(id)}/${action}`, {method: 'POST'});
    showToast(result.state === 'PLANNED' ? 'Dry run only; no firewall change was made.' : `${action} completed: ${result.action}`, result.state === 'FAILED' ? 'error' : 'success');
    await refreshData();
    await openIncident(id);
  } catch (error) { showToast(error.message, 'error'); }
}
async function copyText(text, successText) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(successText, 'success');
  } catch {
    showToast('Clipboard access is unavailable; select and copy the text manually.', 'error');
  }
}

$('loginForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const candidate = tokenInput.value.trim();
  $('loginError').textContent = '';
  try {
    const response = await fetch('/api/auth/verify', {method: 'POST', headers: {Authorization: `Bearer ${candidate}`}, cache: 'no-store'});
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.detail || 'Unable to authenticate');
    state.token = candidate;
    tokenInput.value = '';
    loginDialog.close();
    $('signOut').hidden = false;
    ['refresh', 'export', 'statusFilter', 'severityFilter', 'incidentSearch'].forEach((id) => { $(id).disabled = false; });
    await refreshData();
    await connectSocket();
    startPolling();
  } catch (error) {
    $('loginError').textContent = error.message;
    tokenInput.focus();
  }
});
$('signOut').addEventListener('click', () => { clearSession(); showLogin('Signed out.'); });
$('refresh').addEventListener('click', () => refreshData());
$('export').addEventListener('click', exportData);
$('statusFilter').addEventListener('change', () => {
  state.incidentPage = 0;
  state.incidentCursors = [null];
  state.incidentNextCursor = null;
  refreshData();
});
$('severityFilter').addEventListener('change', renderIncidents);
$('incidentSearch').addEventListener('input', renderIncidents);
$('previousPage').addEventListener('click', () => {
  if (!state.token || state.refreshing || state.incidentPage <= 0) return;
  state.incidentPage -= 1;
  refreshData();
});
$('nextPage').addEventListener('click', () => {
  if (!state.token || state.refreshing || !state.incidentHasMore || !state.incidentNextCursor) return;
  state.incidentCursors[state.incidentPage + 1] = state.incidentNextCursor;
  state.incidentPage += 1;
  refreshData();
});
$('endpointPrevious').addEventListener('click', () => {
  if (!state.token || state.refreshing || state.devicePage === 0) return;
  state.devicePage -= 1;
  refreshData();
});
$('endpointNext').addEventListener('click', () => {
  if (!state.token || state.refreshing || !state.deviceNextCursor) return;
  state.deviceCursors[state.devicePage + 1] = state.deviceNextCursor;
  state.devicePage += 1;
  refreshData();
});
document.querySelectorAll('[data-view]').forEach((button) => button.addEventListener('click', () => setView(button.dataset.view)));
document.querySelectorAll('[data-go]').forEach((button) => button.addEventListener('click', () => setView(button.dataset.go)));
$('incidentRows').addEventListener('click', (event) => {
  const row = event.target.closest('[data-incident-id]');
  if (row) openIncident(row.dataset.incidentId);
});
$('incidentRows').addEventListener('keydown', (event) => {
  if ((event.key === 'Enter' || event.key === ' ') && event.target.matches('tr[data-incident-id]')) {
    event.preventDefault();
    openIncident(event.target.dataset.incidentId);
  }
});
$('activityFeed').addEventListener('click', (event) => {
  const button = event.target.closest('[data-incident-id]');
  if (button) openInvestigation(button.dataset.incidentId);
});
$('responseRows').addEventListener('click', (event) => {
  const button = event.target.closest('[data-incident-id]');
  if (button) openInvestigation(button.dataset.incidentId);
});
$('detailBody').addEventListener('click', (event) => {
  const button = event.target.closest('button[data-action]');
  if (button && !button.disabled) doAction(button.dataset.action, button.dataset.incidentId);
});
$('cancelConfirm').addEventListener('click', () => { state.pendingAction = null; $('confirmDialog').close(); });
$('confirmForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const pending = state.pendingAction;
  state.pendingAction = null;
  $('confirmDialog').close();
  if (pending) await performAction(pending.action, pending.id);
});
$('copyEndpoint').addEventListener('click', () => copyText($('eventEndpoint').textContent, 'Ingestion endpoint copied.'));
$('copyExample').addEventListener('click', () => copyText($('curlExample').textContent, 'Onboarding snippet copied.'));
window.addEventListener('beforeunload', () => { closeSocket(); state.token = ''; });
clearSession();
showLogin();
