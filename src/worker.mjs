import { analyzeDiff, DiffSpecError } from './analyzer.mjs';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization'
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS
    }
  });
}

const OPENAPI_SPEC = {
  openapi: '3.1.0',
  info: {
    title: 'DiffSpec API',
    version: '0.1.0',
    description: 'Parse git diffs & PRs into behavioral contracts, risk hotspots, and bounded risk scores.'
  },
  paths: {
    '/health': {
      get: {
        summary: 'Health check',
        responses: { '200': { description: 'Service is healthy' } }
      }
    },
    '/v1/analyze': {
      post: {
        summary: 'Analyze a unified git diff',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['diff'],
                properties: {
                  diff: { type: 'string', description: 'Unified git diff text (max 512 KiB)' }
                }
              }
            }
          }
        },
        responses: {
          '200': { description: 'Analysis result with risk_score, hotspots, contracts, and stats' },
          '400': { description: 'Invalid or empty diff payload' },
          '413': { description: 'Diff exceeds 512 KiB limit' }
        }
      }
    }
  }
};

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ status: 'ok', service: 'diffspec', version: '0.1.0' });
    }

    if (request.method === 'GET' && url.pathname === '/openapi.json') {
      return jsonResponse(OPENAPI_SPEC);
    }

    if (request.method === 'POST' && url.pathname === '/v1/analyze') {
      const contentLength = Number(request.headers.get('content-length') || 0);
      if (contentLength > 600 * 1024) {
        return jsonResponse({ error: 'Payload exceeds 600 KiB limit', code: 'PAYLOAD_TOO_LARGE' }, 413);
      }

      let rawText;
      try {
        rawText = await request.text();
      } catch {
        return jsonResponse({ error: 'Failed to read request body', code: 'INVALID_BODY' }, 400);
      }
      if (rawText.length > 600 * 1024) {
        return jsonResponse({ error: 'Payload exceeds 600 KiB limit', code: 'PAYLOAD_TOO_LARGE' }, 413);
      }

      let body;
      try {
        body = JSON.parse(rawText);
      } catch {
        return jsonResponse({ error: 'Invalid JSON body', code: 'INVALID_JSON' }, 400);
      }

      if (!body || typeof body !== 'object') {
        return jsonResponse({ error: 'Request body must be a JSON object', code: 'INVALID_BODY' }, 400);
      }

      try {
        const result = analyzeDiff(body.diff);
        return jsonResponse(result, 200);
      } catch (err) {
        if (err instanceof DiffSpecError) {
          return jsonResponse({ error: err.message, code: err.code }, err.status);
        }
        return jsonResponse({ error: 'Internal analysis error', code: 'INTERNAL_ERROR' }, 500);
      }
    }

    return jsonResponse({ error: 'Not found', code: 'NOT_FOUND' }, 404);
  }
};
