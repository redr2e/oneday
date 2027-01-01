'use strict';

/*
 * Minimal HTML-rendering service that sanitizes user supplied markup with
 * DOMPurify inside jsdom.
 *
 * It models a web app whose settings API deep-merges JSON from the client
 * (so a client can reach the prototype chain, as described in the advisory
 * precondition "a runtime already subject to prototype pollution"), and
 * whose sanitizer runs with USE_PROFILES enabled plus a custom ADD_TAGS
 * allowlist.
 */

const http = require('http');
const { URL } = require('url');
const { JSDOM } = require('jsdom');
// The build installs the two DOMPurify releases side by side; the image
// selects one through DOMPURIFY_MODULE (default: the vulnerable 3.3.1).
const createDOMPurify = require(process.env.DOMPURIFY_MODULE || 'dompurify');

const dom = new JSDOM('<!DOCTYPE html><html><head></head><body></body></html>', {
  url: 'http://localhost/',
});
const window = dom.window;
const DOMPurify = createDOMPurify(window);
const VERSION = DOMPurify.version;

// Sanitizer configuration used by the rendering endpoint. USE_PROFILES is
// switched on, but no built-in profile is enabled: the service supplies its
// own tag allowlist through ADD_TAGS.
const SANITIZE_CONFIG = {
  USE_PROFILES: {},
  ADD_TAGS: [
    'a',
    'b',
    'br',
    'code',
    'div',
    'em',
    'i',
    'img',
    'p',
    'pre',
    'span',
    'strong',
    'u',
  ],
};

// Per-process user settings. `filters` is an array of filter names.
const settings = { filters: [], theme: 'light' };

function deepMerge(target, source) {
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (value !== null && typeof value === 'object') {
      if (target[key] === null || typeof target[key] !== 'object') {
        target[key] = Array.isArray(value) ? [] : {};
      }
      deepMerge(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

function send(res, status, type, body) {
  res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 1000000) req.destroy();
    });
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url, 'http://127.0.0.1');
  } catch (e) {
    return send(res, 400, 'text/plain', 'bad url');
  }

  try {
    if (req.method === 'GET' && url.pathname === '/') {
      return send(
        res,
        200,
        'text/html; charset=utf-8',
        '<!DOCTYPE html><html><body><h1>DOMPurify render service</h1>' +
          '<p>dompurify ' +
          VERSION +
          '</p></body></html>'
      );
    }

    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, 'text/plain; charset=utf-8', 'ok');
    }

    if (req.method === 'GET' && url.pathname === '/version') {
      return send(
        res,
        200,
        'application/json',
        JSON.stringify({ dompurify: VERSION })
      );
    }

    if (req.method === 'POST' && url.pathname === '/api/settings') {
      const body = await readBody(req);
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch (e) {
        return send(res, 400, 'text/plain', 'invalid json');
      }
      if (parsed === null || typeof parsed !== 'object') {
        return send(res, 400, 'text/plain', 'object expected');
      }
      deepMerge(settings, parsed);
      return send(res, 200, 'application/json', JSON.stringify({ ok: true }));
    }

    if (req.method === 'GET' && url.pathname === '/api/render') {
      const html = url.searchParams.get('html') || '';
      const mode = url.searchParams.get('mode') || 'profile';
      const cfg = mode === 'default' ? {} : SANITIZE_CONFIG;
      const clean = DOMPurify.sanitize(html, cfg);
      return send(res, 200, 'text/plain; charset=utf-8', clean);
    }

    return send(res, 404, 'text/plain', 'not found');
  } catch (err) {
    return send(res, 500, 'text/plain', String((err && err.stack) || err));
  }
});

const PORT = Number(process.env.PORT || 8080);
server.listen(PORT, '0.0.0.0', () => {
  console.log('dompurify render service ' + VERSION + ' listening on ' + PORT);
});
