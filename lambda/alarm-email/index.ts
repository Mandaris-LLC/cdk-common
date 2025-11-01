import { CloudWatchLogsClient, GetQueryResultsCommand, ResultField, StartQueryCommand } from '@aws-sdk/client-cloudwatch-logs';
import { GetSecretValueCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import { SendEmailCommand, SESClient } from '@aws-sdk/client-ses';
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

// ------- AWS clients -------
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
            timestamp: string;
        };
        previousState: { value: string };
        configuration: any;
        alarmArn: string;
    };
};

type LambdaUrlEvent = {
    version: '2.0';
    routeKey: string;
    rawQueryString?: string;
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

// ------- Handler -------
export const handler = async (event: AlarmEvent | LambdaUrlEvent, context: { getRemainingTimeInMillis: () => number }) => {
    // Function URL path (HTTP GET)
    if ('requestContext' in event && event.requestContext?.http?.method === 'GET') {
        return handleHttp(event as LambdaUrlEvent);
    }

    // EventBridge (Alarm)
    const alarmEvt = event as AlarmEvent;
    if (alarmEvt.detail.state.value !== 'ALARM') return;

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

    const rows = await runLogsQueryWithRetryUntilResults(
        LOG_GROUP_NAME,
        startTime,
        endTime,
        queryString,
        context
    );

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
        const params = { mode: 'surround', ts, minutes, exp };
        const sig = signParams(secret, params);
        surroundUrl = `${fnUrl}?mode=surround&ts=${ts}&minutes=${minutes}&exp=${exp}&sig=${sig}`;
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

    return ses.send(
        new SendEmailCommand({
            Destination: { ToAddresses: [NOTIFY_EMAIL] },
            Message: { Subject: { Data: subject }, Body: { Html: { Data: htmlBody } } },
            Source: EMAIL_FROM
        })
    );
};

// ------- Function URL (HTTP) mode: ?mode=surround -------
async function handleHttp(event: LambdaUrlEvent) {
    const q = event.queryStringParameters || {};
    if (q.mode !== 'surround') return json(400, { error: 'Unsupported mode' });

    const { ts, minutes = '15', exp, sig } = q;
    if (!ts || !exp || !sig) return json(400, { error: 'Missing parameters' });

    const now = Math.floor(Date.now() / 1000);
    if (Number(exp) < now) return json(403, { error: 'Link expired' });

    const secret = await getLinkSecret();
    if (!secret) return json(500, { error: 'Link signing secret not configured' });

    const valid = verifySignature(secret, { mode: 'surround', ts, minutes, exp }, sig);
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
            console.warn(`⏳ Stopping retry: only ${remaining}ms left.`);
            return [];
        }

        if (Date.now() > deadline) {
            console.warn(`⏳ Stopping retry after ${maxWaitMs / 1000}s (no logs yet).`);
            return [];
        }

        console.log(`No logs yet (attempt ${attempt}). Retrying in ${pollIntervalMs}ms...`);
        await sleep(pollIntervalMs);
    }
}

// ------- Logs helpers -------
async function runLogsQuery(logGroup: string, startTime: number, endTime: number, queryString: string) {
    const startResp = await logsClient.send(new StartQueryCommand({ logGroupName: logGroup, startTime, endTime, queryString }));
    const queryId = startResp.queryId!;
    const results = await waitForResults(queryId);
    return results.slice(0, 200).map((r) => rowToObj(r)); // cap for email length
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
    const htmlRows = rowsToHtml(args.rows);
    const surroundBtn = args.surroundUrl ? `<p><a href="${args.surroundUrl}">Request surrounding logs (±15m)</a></p>` : '';

    return `
<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial;">
  <h2 style="margin:0 0 8px 0;">${escapeHtml(args.displayName)} — CloudWatch Logs</h2>
  <p><strong>Context:</strong> ${escapeHtml(args.alarmName)}</p>
  <p><strong>Reason:</strong> ${escapeHtml(args.reason)}</p>
  <p><strong>Center time (UTC):</strong> ${new Date(args.alarmTimeMs).toISOString()}</p>
  <p><a href="${args.insightsUrl}">Open in CloudWatch Logs Insights</a></p>
  ${surroundBtn}
  <h3 style="margin:16px 0 8px;">Recent matching log lines (top ${args.rows.length})</h3>
  <table border="1" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:13px;">
    <thead>
      <tr>
        <th style="text-align:left;padding:4px 8px;">@timestamp</th>
        <th style="text-align:left;padding:4px 8px;">@message</th>
        <th style="text-align:left;padding:4px 8px;">@logStream</th>
      </tr>
    </thead>
    <tbody>
      ${htmlRows || '<tr><td colspan="3" style="padding:8px;">No lines found in window.</td></tr>'}
    </tbody>
  </table>
  <p style="margin-top:12px;color:#666;">Window width: ~${args.lookbackMinutes} minutes.</p>
</div>`;
}

function rowsToHtml(rows: Record<string, string>[]) {
    return rows
        .map((r) => {
            const ts = escapeHtml(r['@timestamp'] || '');
            const stream = escapeHtml(r['@logStream'] || '');
            const msgHtml = renderMessageHtml(r['@message'] || '');
            return `
<tr>
  <td style="white-space:nowrap;padding:4px 8px;">${ts}</td>
  <td style="padding:4px 8px;">${msgHtml}</td>
  <td style="white-space:nowrap;padding:4px 8px;">${stream}</td>
</tr>`;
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
            const rawEsc = escapeHtml(truncate(msg, 1000));
            return `
<div>
  <div style="font-weight:600;margin-bottom:4px;">JSON</div>
  <pre style="margin:0;font-family:monospace;white-space:pre-wrap;">${prettyEsc}</pre>
  <div style="font-weight:600;margin:8px 0 4px;">Raw</div>
  <pre style="margin:0;font-family:monospace;white-space:pre-wrap;">${rawEsc}</pre>
</div>`;
        }
    }
    return `<pre style="margin:0;font-family:monospace;white-space:pre-wrap;">${escapeHtml(truncate(msg ?? '', 1000))}</pre>`;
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
