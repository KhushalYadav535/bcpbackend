export class AppError extends Error {
  constructor(statusCode, message, code = 'BAD_REQUEST', details = null) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

const TITLE_MAP = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  409: 'Conflict',
  410: 'Gone',
  422: 'Unprocessable Entity',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
};

function sendProblemJson(res, req, { status, code, detail, details }) {
  const title = TITLE_MAP[status] || 'Error';
  const slug = String(code || 'ERROR').toLowerCase().replaceAll('_', '-');
  res.setHeader('Content-Type', 'application/problem+json');
  return res.status(status).json({
    type: `urn:bcp:error:${slug}`,
    title,
    status,
    detail,
    instance: req.originalUrl,
    code,
    details: details ?? undefined,
    // Compatibility envelope alongside RFC 9457
    error: {
      code,
      message: detail,
      details: details ?? undefined,
    },
  });
}

export function errorHandler(err, req, res, _next) {
  if (err instanceof AppError) {
    return sendProblemJson(res, req, {
      status: err.statusCode,
      code: err.code,
      detail: err.message,
      details: err.details,
    });
  }

  if (err?.name === 'ZodError') {
    return sendProblemJson(res, req, {
      status: 400,
      code: 'VALIDATION_ERROR',
      detail: 'Invalid request payload',
      details: err.issues.map((i) => ({
        path: i.path.join('.'),
        message: i.message,
      })),
    });
  }

  if (err?.code === '23505') {
    return sendProblemJson(res, req, {
      status: 409,
      code: 'CONFLICT',
      detail: 'Duplicate or conflicting active record exists',
      details: err.detail,
    });
  }

  if (err?.code === 'P0001') {
    const msg = err.message || 'Database business rule rejected operation';
    const isSelfCheck = msg.includes('SELF_CHECK_FORBIDDEN');
    const isUnverified = msg.includes('EVIDENCE_NOT_VERIFIED');
    return sendProblemJson(res, req, {
      status: isSelfCheck ? 403 : isUnverified ? 400 : 409,
      code: isSelfCheck
        ? 'SELF_CHECK_FORBIDDEN'
        : isUnverified
          ? 'EVIDENCE_NOT_VERIFIED'
          : 'DB_RULE_VIOLATION',
      detail: msg,
    });
  }

  console.error('[errorHandler]', err);
  return sendProblemJson(res, req, {
    status: 500,
    code: 'INTERNAL_ERROR',
    detail: err?.message || 'Unexpected internal server error',
  });
}
