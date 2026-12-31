/**
 * Minimal, env-gated server error reporting to Sentry.
 *
 * If SENTRY_DSN is not set this module is a no-op: nothing is sent and
 * nothing is logged, so the app runs exactly as before until a DSN is
 * configured in the deployment environment.
 *
 * When a DSN is set (https://<publicKey>@<host>/<projectId>), each error
 * is POSTed as a Sentry envelope to https://<host>/api/<projectId>/envelope/
 * with an X-Sentry-Auth header. This is a server-side fetch, so the
 * browser Content-Security-Policy does not need a connect-src change.
 *
 * Privacy: only the error name, a truncated and scrubbed message and
 * stack, the environment, and caller-supplied context primitives are
 * sent. Context keys that look like credentials, cookies, headers,
 * bodies or email addresses are dropped, and email addresses and
 * credential-looking values inside the message/stack are redacted.
 * Callers must still not pass request headers, cookies or bodies.
 *
 * Reporting must never break the request that failed: every failure
 * here is caught and only logged with console.error.
 */

const MAX_MESSAGE_LENGTH = 1_000;
const MAX_STACK_LENGTH = 8_000;
const MAX_CONTEXT_VALUE_LENGTH = 500;
const SEND_TIMEOUT_MS = 3_000;

const SENSITIVE_CONTEXT_KEY =
  /cookie|authorization|auth|token|secret|password|passwd|api[-_]?key|header|body|email|session|credential/i;

export interface ErrorAlertContext {
  path?: string;
  method?: string;
  [key: string]: unknown;
}

interface ParsedDsn {
  publicKey: string;
  secretKey: string | null;
  envelopeUrl: string;
}

function parseDsn(dsn: string): ParsedDsn | null {
  let url: URL;
  try {
    url = new URL(dsn);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (!url.username || !url.host) return null;

  // Standard DSN path is /<projectId>. Self-hosted DSNs may carry a
  // path prefix before the project id, which the envelope endpoint
  // keeps: /<prefix>/api/<projectId>/envelope/.
  const segments = url.pathname.split('/').filter(Boolean);
  const projectId = segments[segments.length - 1];
  if (!projectId || !/^\d+$/.test(projectId)) return null;
  const prefix = segments.slice(0, -1).join('/');
  const envelopePath = `${prefix ? `/${prefix}` : ''}/api/${projectId}/envelope/`;

  return {
    publicKey: decodeURIComponent(url.username),
    secretKey: url.password ? decodeURIComponent(url.password) : null,
    envelopeUrl: `${url.protocol}//${url.host}${envelopePath}`,
  };
}

function scrub(text: string): string {
  return text
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[redacted-email]')
    .replace(/(bearer\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[redacted]')
    .replace(
      /((?:password|passwd|secret|token|api[-_]?key|authorization)\s*[:=]\s*)\S+/gi,
      '$1[redacted]'
    );
}

function truncate(text: string, maxLength: number): string {
  return text.length > maxLength ? `${text.slice(0, maxLength)}...` : text;
}

function sanitiseContext(
  context: ErrorAlertContext | undefined
): Record<string, string | number | boolean> {
  const safe: Record<string, string | number | boolean> = {};
  if (!context) return safe;
  for (const [key, value] of Object.entries(context)) {
    if (SENSITIVE_CONTEXT_KEY.test(key)) continue;
    if (typeof value === 'string') {
      safe[key] = truncate(scrub(value), MAX_CONTEXT_VALUE_LENGTH);
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      safe[key] = value;
    }
    // Objects, arrays and everything else are dropped rather than
    // serialised, so nested headers/cookies can never ride along.
  }
  return safe;
}

interface StackFrame {
  filename: string;
  function?: string;
  lineno?: number;
  colno?: number;
  in_app: boolean;
}

function parseStackFrames(stack: string): StackFrame[] {
  const frames: StackFrame[] = [];
  for (const line of stack.split('\n')) {
    // V8 format: "    at functionName (/path/to/file.js:12:34)"
    // or "    at /path/to/file.js:12:34".
    const match = line.match(/^\s*at\s+(?:(.+?)\s+\()?(.+?):(\d+):(\d+)\)?\s*$/);
    if (!match) continue;
    const filename = scrub(match[2] ?? '');
    const functionName = match[1];
    frames.push({
      filename: truncate(filename, MAX_CONTEXT_VALUE_LENGTH),
      ...(functionName
        ? { function: truncate(scrub(functionName), 200) }
        : {}),
      lineno: Number(match[3]),
      colno: Number(match[4]),
      in_app:
        !filename.includes('node_modules') && !filename.startsWith('node:'),
    });
  }
  // Sentry expects frames oldest first; V8 stacks are newest first.
  return frames.reverse();
}

/**
 * Report a server error to Sentry if SENTRY_DSN is configured.
 * No-op when it is not. Never throws.
 */
export async function reportServerError(
  err: unknown,
  context?: ErrorAlertContext
): Promise<void> {
  const dsn = process.env.SENTRY_DSN;
  if (!dsn) return;

  try {
    const parsed = parseDsn(dsn);
    if (!parsed) {
      console.error('[error-alert] SENTRY_DSN is set but could not be parsed; error not reported.');
      return;
    }

    const error = err instanceof Error ? err : new Error(String(err));
    const message = truncate(scrub(error.message || 'Unknown error'), MAX_MESSAGE_LENGTH);
    const stack = error.stack
      ? truncate(scrub(error.stack), MAX_STACK_LENGTH)
      : undefined;
    const frames = stack ? parseStackFrames(stack) : [];
    const safeContext = sanitiseContext(context);

    const eventId = crypto.randomUUID().replace(/-/g, '');
    const event: Record<string, unknown> = {
      event_id: eventId,
      timestamp: new Date().toISOString(),
      platform: 'node',
      level: 'error',
      environment: process.env.SENTRY_ENVIRONMENT || 'production',
      ...(process.env.VERCEL_GIT_COMMIT_SHA
        ? { release: process.env.VERCEL_GIT_COMMIT_SHA }
        : {}),
      logger: 'jp-academy-server',
      message: { formatted: message },
      exception: {
        values: [
          {
            type: error.name || 'Error',
            value: message,
            ...(frames.length > 0 ? { stacktrace: { frames } } : {}),
          },
        ],
      },
      tags: {
        ...(typeof safeContext.method === 'string'
          ? { method: safeContext.method }
          : {}),
        ...(typeof safeContext.path === 'string' ? { path: safeContext.path } : {}),
      },
      extra: {
        ...safeContext,
        ...(stack ? { stack } : {}),
      },
    };

    const payload = JSON.stringify(event);
    const envelope = [
      JSON.stringify({ event_id: eventId, sent_at: new Date().toISOString() }),
      JSON.stringify({
        type: 'event',
        length: new TextEncoder().encode(payload).length,
      }),
      payload,
    ].join('\n');

    const auth = [
      'Sentry sentry_version=7',
      'sentry_client=jp-academy-error-alert/1.0',
      `sentry_key=${parsed.publicKey}`,
      ...(parsed.secretKey ? [`sentry_secret=${parsed.secretKey}`] : []),
    ].join(', ');

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), SEND_TIMEOUT_MS);
    try {
      const response = await fetch(parsed.envelopeUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-sentry-envelope',
          'X-Sentry-Auth': auth,
        },
        body: envelope,
        signal: controller.signal,
      });
      if (!response.ok) {
        console.error(
          `[error-alert] Sentry rejected the error report (HTTP ${response.status}).`
        );
      }
    } finally {
      clearTimeout(timeout);
    }
  } catch (reportError) {
    console.error(
      '[error-alert] Failed to report server error:',
      reportError instanceof Error ? reportError.message : 'unknown error'
    );
  }
}
