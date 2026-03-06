import { CloudWatchClient, SetAlarmStateCommand } from '@aws-sdk/client-cloudwatch';
import { CloudWatchLogsClient, FilterLogEventsCommand, GetQueryResultsCommand, ResultField, StartQueryCommand } from '@aws-sdk/client-cloudwatch-logs';
import { GetSecretValueCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import { SendEmailCommand, SESClient } from '@aws-sdk/client-ses';
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

// ------- AWS clients -------
const cw = new CloudWatchClient({});
const logsClient = new CloudWatchLogsClient({});
const ses = new SESClient({});
const secrets = new SecretsManagerClient({});
const ssm = new SSMClient({});

// ------- Env -------
const LOG_GROUP_NAME = process.env.LOG_GROUP_NAME!;
const DISPLAY_NAME = process.env.DISPLAY_NAME || 'Service';
const NOTIFY_EMAIL = process.env.NOTIFY_EMAIL!;
const EMAIL_FROM = process.env.EMAIL_FRPOM!;
const IGNORE_PATTERNS: string[] = JSON.parse(process.env.IGNORE_PATTERNS || '[]');
const LOOKBACK_MINUTES = parseInt(process.env.LOOKBACK_MINUTES || '5', 10);
const LINK_SIGNING_SECRET_ARN = process.env.LINK_SIGNING_SECRET_ARN;
const FUNCTION_URL_PARAM = process.env.FUNCTION_URL_PARAM!;

// ------- Types -------
type AlarmEvent = {
    version: string;
    id: string;
    'detail-type': 'CloudWatch Alarm State Change';
    source: 'aws.cloudwatch';
    account: string;
    time: string;
    region: string;
    resources: string[];
    detail: {
        alarmName: string;
        state: {
            value: 'ALARM' | 'OK' | 'INSUFFICIENT_DATA';
            reason: string;
            reasonData?: string; // JSON: { evaluatedDatapoints: [{ timestamp, value, ... }] }
            timestamp: string;
        };
        previousState: { value: string };
        configuration: any;
        alarmArn: string;
    };
};

// Deduplication: skip re-triggers caused by the same evaluated datapoints
// (persists across warm Lambda invocations within the same container)
const seenDatapoints = new Set<string>();

type LambdaUrlEvent = {
    version: '2.0';
    routeKey: string;
    rawQueryString?: string;
    body?: string;
    queryStringParameters?: Record<string, string>;
    requestContext?: { http?: { method?: string } };
};

// ------- Secret cache for link signing -------
let LINK_SECRET_CACHE: string | null = null;
async function getLinkSecret(): Promise<string | null> {
    if (!LINK_SIGNING_SECRET_ARN) return null;
    if (LINK_SECRET_CACHE) return LINK_SECRET_CACHE;
    const r = await secrets.send(new GetSecretValueCommand({ SecretId: LINK_SIGNING_SECRET_ARN }));
    LINK_SECRET_CACHE = r.SecretString || '';
    return LINK_SECRET_CACHE;
}

let FUNCTION_URL_CACHE: string | null = null;
async function getFunctionUrl(): Promise<string | null> {
    if (FUNCTION_URL_CACHE) return FUNCTION_URL_CACHE;
    const r = await ssm.send(new GetParameterCommand({ Name: FUNCTION_URL_PARAM }));
    FUNCTION_URL_CACHE = r.Parameter?.Value || null;
    return FUNCTION_URL_CACHE!;
}

const resetAlarm = (alarmEvt: AlarmEvent) => {
    return cw.send(
        new SetAlarmStateCommand({
            AlarmName: alarmEvt.detail.alarmName,
            StateValue: 'OK',
            StateReason: 'Reset by alarm handler after notification'
        })
    );
};

// ------- Handler -------
export const handler = async (event: AlarmEvent | LambdaUrlEvent, context: { getRemainingTimeInMillis: () => number }) => {
    // Function URL path (HTTP GET)
    if ('requestContext' in event && event.requestContext?.http?.method) {
        return handleHttp(event as LambdaUrlEvent);
    }

    // EventBridge (Alarm)
    const alarmEvt = event as AlarmEvent;
    if (alarmEvt.detail.state.value !== 'ALARM') return;

    // Deduplicate by evaluatedDatapoints timestamps — same datapoints = same error window
    const reasonData = alarmEvt.detail.state.reasonData ? JSON.parse(alarmEvt.detail.state.reasonData) : null;
    const datapointKeys: string[] = (reasonData?.evaluatedDatapoints ?? []).map((dp: any) => `${alarmEvt.detail.alarmName}:${dp.timestamp}`);
    if (datapointKeys.length > 0 && datapointKeys.every((k) => seenDatapoints.has(k))) {
        console.log(`Skipping duplicate alarm ${alarmEvt.detail.alarmName}: all datapoints already processed`);
        await resetAlarm(alarmEvt);
        return;
    }
    datapointKeys.forEach((k) => seenDatapoints.add(k));

    console.log(`Processing alarm ${alarmEvt.detail.alarmName}...`);
    console.log(event);

    const alarmName = alarmEvt.detail.alarmName;
    const reason = alarmEvt.detail.state.reason;
    const alarmTimeMs = new Date(alarmEvt.detail.state.timestamp).getTime();

    // Query for recent errors
    const ignoreFilters = IGNORE_PATTERNS.map((p) => `and not @message like /${escapeRegex(p)}/`).join(' ');
    const queryString = `fields @timestamp, @message, @logStream
| filter @message like "error"
  ${ignoreFilters}
| sort @timestamp desc
| limit 50`.trim();

    const endTime = Math.floor(alarmTimeMs / 1000);
    const startTime = endTime - LOOKBACK_MINUTES * 60;

    const rows = await runLogsQueryWithRetryUntilResults(LOG_GROUP_NAME, startTime, endTime, queryString, context);

    const insightsUrl = buildLogsInsightsUrl({
        region: process.env.AWS_REGION || 'us-east-1',
        logGroup: LOG_GROUP_NAME,
        startTime,
        endTime,
        queryString
    });

    // Optionally include a signed “surrounding logs” link (±15m, expires in 3 days)
    let surroundUrl = '';
    const [fnUrl, secret] = await Promise.all([getFunctionUrl(), getLinkSecret()]);
    if (fnUrl && secret) {
        const minutes = '15';
        const ts = String(Math.floor(alarmTimeMs / 1000));
        const exp = String(Math.floor(Date.now() / 1000) + 3 * 24 * 3600);
        const paramsToSign = { ts, minutes, exp };
        const sig = signParams(secret, paramsToSign);
        surroundUrl = `${fnUrl}?mode=surroundPage&ts=${ts}&minutes=${minutes}&exp=${exp}&sig=${sig}`;
    }

    const subject = `[${DISPLAY_NAME}] ERROR Alarm`;
    const htmlBody = makeEmailHtml({
        displayName: DISPLAY_NAME,
        alarmName,
        reason,
        alarmTimeMs,
        insightsUrl,
        rows,
        lookbackMinutes: LOOKBACK_MINUTES,
        surroundUrl
    });

    await ses.send(
        new SendEmailCommand({
            Destination: { ToAddresses: [NOTIFY_EMAIL] },
            Message: { Subject: { Data: subject }, Body: { Html: { Data: htmlBody } } },
            Source: EMAIL_FROM
        })
    );

    await resetAlarm(alarmEvt);

    return;
};

async function handleSurroundPage(event: LambdaUrlEvent) {
    const q = event.queryStringParameters || {};
    const { ts, minutes = '15', exp, sig } = q;

    // You can skip signature validation here (safe page), or do it if you prefer
    const html = `
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Request Surrounding Logs</title>
  <style>
    body {
      font-family: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial;
      margin: 0; padding: 2rem;
      text-align: center;
      color: #222;
    }
    button {
      background: #0070f3;
      color: white;
      border: none;
      border-radius: 8px;
      padding: 12px 20px;
      font-size: 16px;
      cursor: pointer;
    }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    pre { text-align: left; margin-top: 1rem; font-size: 13px; white-space: pre-wrap; }
  </style>
</head>
<body>
  <h1>Surrounding Logs Request</h1>
  <p>This page allows you to manually request the logs around the alarm time.</p>
  <button id="reqBtn">Request Logs</button>
  <pre id="out"></pre>

  <script>
  const params = ${JSON.stringify({ ts, minutes, exp, sig })};
  const btn = document.getElementById('reqBtn');
  const out = document.getElementById('out');

  btn.addEventListener('click', async () => {
    btn.disabled = true;
    out.textContent = 'Requesting logs...';
    try {
      const res = await fetch(window.location.origin + window.location.pathname + '?mode=surround', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify(params)
      });
      const text = await res.text();
      out.textContent = '✅ Request sent. Check your email for logs.';
    } catch (err) {
      out.textContent = '❌ Error: ' + err.message;
    } finally {
      btn.disabled = false;
    }
  });
  </script>
</body>
</html>
`;
    return {
        statusCode: 200,
        headers: { 'content-type': 'text/html; charset=utf-8', 'access-control-allow-origin': '*' },
        body: html
    };
}

async function handleHttp(event: LambdaUrlEvent) {
    const q = event.queryStringParameters || {};
    const method = event.requestContext?.http?.method || 'GET';

    // Serve the HTML landing page (GET)
    if (q.mode === 'surroundPage' && method === 'GET') {
        return handleSurroundPage(event);
    }

    // Handle actual log request (POST from button)
    if (q.mode === 'surround' && event.body) {
        const body = typeof event.body === 'string' ? JSON.parse(event.body) : {};
        return handleSurroundPost(body);
    }

    return json(400, { error: 'Unsupported mode' });
}

// ------- Function URL (HTTP) mode: ?mode=surround -------
async function handleSurroundPost(payload: { ts?: string; minutes?: string; exp?: string; sig?: string }) {
    const { ts, minutes = '15', exp, sig } = payload || {};
    if (!ts || !exp || !sig) return json(400, { error: 'Missing parameters' });

    const now = Math.floor(Date.now() / 1000);
    if (Number(exp) < now) return json(403, { error: 'Link expired' });

    const secret = await getLinkSecret();
    if (!secret) return json(500, { error: 'Link signing secret not configured' });

    const valid = verifySignature(secret, { ts, minutes, exp }, sig);
    if (!valid) return json(403, { error: 'Invalid signature' });

    const center = Number(ts);
    const windowSec = Number(minutes) * 60;
    const startTime = center - windowSec;
    const endTime = center + windowSec;

    const ignoreFilters = IGNORE_PATTERNS.map((p) => `and not @message like /${escapeRegex(p)}/`).join(' ');
    const queryString = `fields @timestamp, @message, @logStream
| filter @message like /(?i)(error|exception|fatal|warn)/
  ${ignoreFilters}
| sort @timestamp desc
| limit 200`.trim();

    const rows = await runLogsQuery(LOG_GROUP_NAME, startTime, endTime, queryString);
    const insightsUrl = buildLogsInsightsUrl({
        region: process.env.AWS_REGION || 'us-east-1',
        logGroup: LOG_GROUP_NAME,
        startTime,
        endTime,
        queryString
    });

    const subject = `[${DISPLAY_NAME}] Surrounding Logs (±${minutes}m)`;
    const htmlBody = makeEmailHtml({
        displayName: DISPLAY_NAME,
        alarmName: 'Surrounding Logs',
        reason: `Manual request via link (±${minutes}m)`,
        alarmTimeMs: center * 1000,
        insightsUrl,
        rows,
        lookbackMinutes: Number(minutes) * 2,
        surroundUrl: '' // no chaining
    });

    await ses.send(
        new SendEmailCommand({
            Destination: { ToAddresses: [NOTIFY_EMAIL] },
            Message: { Subject: { Data: subject }, Body: { Html: { Data: htmlBody } } },
            Source: EMAIL_FROM
        })
    );

    return json(200, { ok: true, sent: true });
}

async function runLogsQueryWithRetryUntilResults(
    logGroup: string,
    startTime: number,
    endTime: number,
    queryString: string,
    context: any,
    pollIntervalMs = 2000,
    maxWaitMs = 60000
): Promise<Record<string, string>[]> {
    const deadline = Date.now() + maxWaitMs;
    let attempt = 0;

    while (true) {
        attempt++;
        const rows = await runLogsQuery(logGroup, startTime, endTime, queryString);
        if (rows.length > 0) {
            console.log(`✅ Logs found after ${attempt} attempt(s).`);
            return rows;
        }

        const remaining = context.getRemainingTimeInMillis?.() ?? 0;
        if (remaining < pollIntervalMs + 3000) {
            console.warn(`⏳ Stopping retry: only ${remaining}ms left. Will try fallback.`);
            break;
        }

        if (Date.now() > deadline) {
            console.warn(`⏳ Stopping retry after ${maxWaitMs / 1000}s (no logs yet). Will try fallback.`);
            break;
        }

        console.log(`No logs yet (attempt ${attempt}). Retrying in ${pollIntervalMs}ms...`);
        await sleep(pollIntervalMs);
    }

    // --- FALLBACK: direct CloudWatch Logs scan for the same window ---
    console.log('🔁 Falling back to FilterLogEvents for window', { startTime, endTime });
    const fallbackRows = await fallbackFetchLogs(logGroup, startTime, endTime);
    if (fallbackRows.length === 0) {
        console.log('⚪ Fallback also returned 0 rows.');
    }
    return fallbackRows;
}

// ------- Logs helpers -------
async function runLogsQuery(logGroup: string, startTime: number, endTime: number, queryString: string) {
    const startResp = await logsClient.send(new StartQueryCommand({ logGroupName: logGroup, startTime, endTime, queryString }));
    const queryId = startResp.queryId!;
    const results = await waitForResults(queryId);
    return results.slice(0, 200).map((r) => rowToObj(r)); // cap for email length
}

async function fallbackFetchLogs(logGroup: string, startTimeSec: number, endTimeSec: number): Promise<Record<string, string>[]> {
    // FilterLogEvents expects ms
    const startTime = startTimeSec * 1000;
    const endTime = endTimeSec * 1000;

    const matched: Record<string, string>[] = [];
    let nextToken: string | undefined = undefined;
    const maxToCollect = 200;

    // we want roughly the same semantics as the Insight query:
    // messages that look like errors/warnings, and NOT in IGNORE_PATTERNS
    const isIgnored = (msg: string) => {
        const lower = msg.toLowerCase();
        return IGNORE_PATTERNS.some((p) => lower.includes(p.toLowerCase()));
    };

    do {
        const res = await logsClient.send(
            new FilterLogEventsCommand({
                logGroupName: logGroup,
                startTime,
                endTime,
                nextToken,
                limit: 1000 // we filter in-memory, so grab a chunk
            })
        );

        const events = res.events ?? [];
        for (const ev of events) {
            const msg = ev.message ?? '';
            const lower = msg.toLowerCase();

            // rough error-ish check to mimic your Insights query
            const looksError = lower.includes('error') || lower.includes('exception') || lower.includes('fatal');

            if (!looksError) continue;
            if (isIgnored(msg)) continue;

            matched.push({
                '@timestamp': ev.timestamp ? new Date(ev.timestamp).toISOString() : '',
                '@message': msg,
                '@logStream': ev.logStreamName ?? ''
            });

            if (matched.length >= maxToCollect) break;
        }

        nextToken = res.nextToken;
    } while (nextToken && matched.length < maxToCollect);

    // sort newest first, like your table
    matched.sort((a, b) => (a['@timestamp'] > b['@timestamp'] ? -1 : 1));

    return matched.slice(0, maxToCollect);
}

async function waitForResults(queryId: string) {
    // Poll up to ~6 seconds
    for (let i = 0; i < 12; i++) {
        const res = await logsClient.send(new GetQueryResultsCommand({ queryId }));
        if (res.status === 'Complete' || res.status === 'Failed' || res.status === 'Cancelled') {
            return res.results ?? [];
        }
        await sleep(500);
    }
    return [];
}

function rowToObj(row: ResultField[]) {
    const o: Record<string, string> = {};
    for (const { field, value } of row) o[field!] = value ?? '';
    return o;
}

// ------- Email rendering -------
function makeEmailHtml(args: {
    displayName: string;
    alarmName: string;
    reason: string;
    alarmTimeMs: number;
    insightsUrl: string;
    rows: Record<string, string>[];
    lookbackMinutes: number;
    surroundUrl?: string;
}) {
    const htmlRowsTable = rowsToHtml(args.rows);
    const htmlRowsCards = rowsToCardsHtml(args.rows);

    const alarmTime = new Date(args.alarmTimeMs);
    const utc = alarmTime.toISOString();
    const pst = alarmTime.toLocaleString('en-US', { timeZone: 'America/Los_Angeles' });

    return `
<!doctype html>
<html>
<head>
  <meta http-equiv="x-ua-compatible" content="ie=edge">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    /* Layout & base */
    .container { max-width:960px;margin:0 auto;padding:16px 20px; }
    .muted { color:#666; }
    .section-title { margin:18px 0 10px; }
    .content { background:#fff;border:1px solid #eaeaea;border-radius:12px;padding:16px; }

    /* Buttons (email-safe) */
    .btn-row { margin:14px 0 10px; display:flex; flex-wrap:wrap; gap:10px; }
    .btn { display:inline-block;padding:11px 16px;border-radius:10px;text-decoration:none;
           font-weight:600; border:1px solid transparent; line-height:1;
           text-align:center; box-sizing:border-box; word-break:break-word; }
    .btn-primary { background:#2563eb;color:#fff;border-color:#2563eb; }
    .btn-secondary { background:#f8fafc;color:#0f172a;border-color:#e5e7eb; }

    /* Table */
    .log-table-wrap { overflow-x:auto; }
    .log-table { border-collapse:collapse; width:100%; font-size:13px; table-layout:fixed; }
    .log-table th, .log-table td { text-align:left; padding:10px; border:1px solid #e5e5e5; vertical-align:top; }

    /* narrow columns */
    .ts-col { width: 150px; white-space:nowrap; }
    .stream-col { width: 150px; word-break:break-all; overflow-wrap:anywhere; }

    /* message column should take the rest */
    .msg-col { width:auto; }

    .nowrap { white-space:nowrap; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; }
    .pre { white-space:pre-wrap; word-break:break-word; overflow-wrap:anywhere; }

    /* Mobile card view (hidden on desktop) */
    .mobile-cards { display:none; }

    /* Mobile overrides */
    @media only screen and (max-width:520px) {
      .container { padding:12px; }
      .content { padding:12px; border-radius:10px; }
      .btn-row { flex-direction:column; }
      .btn { width:100%; }
      .log-table-wrap { display:none !important; }
      .mobile-cards { display:block !important; }
      .card { border:1px solid #e5e5e5; border-radius:10px; padding:12px; margin:10px 0; background:#fff; }
      .card-row { margin:6px 0; }
      .label { font-weight:600; display:block; margin-bottom:2px; }
      .mono { font-size:12px; line-height:1.35; }
      a { word-break:break-word; }
    }
  </style>
</head>
<body style="margin:0;padding:0;background:#f6f7fb;">
  <div class="container" style="font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial;">
    <h2 style="margin:14px 0 10px;">${escapeHtml(args.displayName)} — CloudWatch Logs</h2>
    <div class="content">
      <p style="margin:0 0 6px;"><strong>Context:</strong> ${escapeHtml(args.alarmName)}</p>
      <p style="margin:0 0 2px;"><strong>Time (UTC):</strong> ${utc}</p>
      <p style="margin:0 0 8px;"><strong>Time (PST):</strong> ${pst}</p>

      <!-- Buttons -->
      <div class="btn-row">
        <a class="btn btn-primary" href="${args.insightsUrl}">Open in CloudWatch Logs Insights</a>
        ${args.surroundUrl ? `<a class="btn btn-secondary" href="${args.surroundUrl}">Request surrounding logs (±15m)</a>` : ``}
      </div>

      <h3 class="section-title">Recent matching log lines (top ${args.rows.length})</h3>

      <!-- Desktop table -->
      <div class="log-table-wrap">
        <table class="log-table" role="table" cellpadding="0" cellspacing="0">
          <thead>
            <tr>
              <th class="ts-col">@timestamp</th>
              <th class="msg-col">@message</th>
              <th class="stream-col">@logStream</th>
            </tr>
          </thead>
          <tbody>
            ${htmlRowsTable || '<tr><td colspan="3" style="padding:10px;">No lines found in window.</td></tr>'}
          </tbody>
        </table>
      </div>

      <!-- Mobile stacked cards -->
      <div class="mobile-cards" aria-hidden="false">
        ${htmlRowsCards || '<div class="card">No lines found in window.</div>'}
      </div>

      <p class="muted" style="margin-top:12px;">Window width: ~${args.lookbackMinutes} minutes.</p>
    </div>
  </div>
</body>
</html>`;
}

function rowsToHtml(rows: Record<string, string>[]) {
    return rows
        .map((r) => {
            const ts = escapeHtml(r['@timestamp'] || '');
            const stream = escapeHtml(r['@logStream'] || '');
            const msgHtml = renderMessageHtml(r['@message'] || '');
            return `
<tr>
  <td class="ts-col" style="white-space:nowrap;padding:8px;">${ts}</td>
  <td class="msg-col" style="padding:8px;">${msgHtml}</td>
  <td class="stream-col" style="padding:8px;">${stream}</td>
</tr>`;
        })
        .join('');
}

function rowsToCardsHtml(rows: Record<string, string>[]) {
    return rows
        .map((r) => {
            const ts = escapeHtml(r['@timestamp'] || '');
            const stream = escapeHtml(r['@logStream'] || '');
            const msgHtml = renderMessageHtml(r['@message'] || '');
            return `
<div class="card">
  <div class="card-row">
    <span class="label">@timestamp</span>
    <div class="mono">${ts}</div>
  </div>
  <div class="card-row">
    <span class="label">@message</span>
    <div class="mono pre">${msgHtml}</div>
  </div>
  <div class="card-row">
    <span class="label">@logStream</span>
    <div class="mono">${stream}</div>
  </div>
</div>`;
        })
        .join('');
}

// JSON pretty: try to parse a whole JSON, else substring between { ... }
function renderMessageHtml(msg: string): string {
    const candidate = extractJsonCandidate(msg);
    if (candidate) {
        const pretty = tryPrettyJson(candidate);
        if (pretty) {
            const prettyEsc = escapeHtml(pretty);
            return `
<div>
  <div style="font-weight:600;margin-bottom:4px;">JSON</div>
  <pre class="mono pre" style="margin:0;">${prettyEsc}</pre>
</div>`;
        }
    }
    return `<pre class="mono pre" style="margin:0;">${escapeHtml(truncate(msg ?? '', 1000))}</pre>`;
}

function extractJsonCandidate(s: string): string | null {
    const t = (s ?? '').trim();
    if ((t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']'))) return t;
    const i = t.indexOf('{');
    const j = t.lastIndexOf('}');
    if (i !== -1 && j !== -1 && j > i) return t.slice(i, j + 1).trim();
    return null;
}

function tryPrettyJson(s: string): string | null {
    try {
        const obj = JSON.parse(s);
        return JSON.stringify(obj, null, 2);
    } catch {
        return null;
    }
}

// ------- Deep-link builder (Logs Insights) -------
function buildLogsInsightsUrl(args: {
    region: string;
    logGroup: string;
    startTime: number; // seconds
    endTime: number; // seconds
    queryString: string;
}) {
    const startIso = new Date(args.startTime * 1000).toISOString();
    const endIso = new Date(args.endTime * 1000).toISOString();
    const normalize = (s: string) => s.replace(/\r/g, '');
    const enc = (s: string) => encodeURIComponent(normalize(s)).replace(/%[0-9A-F]{2}/g, (m) => m.replace('%', '*').toLowerCase());

    const rison =
        `~(end~'${enc(endIso)}` +
        `~start~'${enc(startIso)}` +
        `~timeType~'ABSOLUTE` +
        `~tz~'UTC` +
        `~editorString~'${enc(args.queryString)}` +
        `~source~(~'${enc(args.logGroup)})` +
        `~lang~'CWLI)`;

    return `https://${args.region}.console.aws.amazon.com/cloudwatch/home?region=${args.region}` + `#logsV2:logs-insights$3FqueryDetail$3D${rison}`;
}

// ------- Link signing helpers -------
function signParams(secret: string, params: Record<string, string>): string {
    const base = Object.keys(params)
        .sort()
        .map((k) => `${k}=${params[k]}`)
        .join('&');
    return crypto.createHmac('sha256', secret).update(base).digest('hex');
}

function verifySignature(secret: string, params: Record<string, string>, sig: string): boolean {
    const copy = { ...params };
    delete (copy as any).sig;
    const expect = signParams(secret, copy);
    try {
        return crypto.timingSafeEqual(Buffer.from(expect), Buffer.from(sig));
    } catch {
        return false;
    }
}

// ------- Utils -------
function escapeRegex(s: string) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function escapeHtml(s: string) {
    if (s == null) return '';
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function truncate(s: string, n: number) {
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

function sleep(ms: number) {
    return new Promise((r) => setTimeout(r, ms));
}

function json(status: number, body: any) {
    return {
        statusCode: status,
        headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' },
        body: JSON.stringify(body)
    };
}
