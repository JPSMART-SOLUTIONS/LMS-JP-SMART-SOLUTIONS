import type { Instrumentation } from 'next';

/**
 * Report unhandled server errors (Next.js 15 onRequestError hook).
 *
 * Only the request path (query string stripped, since it can carry
 * tokens) and method are forwarded: never headers, cookies or body.
 * Reporting itself is env-gated in lib/error-alert.ts, so this is a
 * no-op until SENTRY_DSN is configured.
 *
 * The reporter is imported dynamically so this file stays safe to load
 * in every runtime Next.js evaluates instrumentation in, and any
 * failure here is swallowed so it can never mask the original error.
 */
export const onRequestError: Instrumentation.onRequestError = async (
  err,
  request
) => {
  try {
    const { reportServerError } = await import('./lib/error-alert');
    await reportServerError(err, {
      path: request.path.split('?')[0],
      method: request.method,
    });
  } catch (reportError) {
    console.error(
      '[instrumentation] Failed to report server error:',
      reportError instanceof Error ? reportError.message : 'unknown error'
    );
  }
};
