'use strict';

/*
 * GHSA-cg2g-xh64-v4q7 harness (DOMPurify SAFE_FOR_TEMPLATES + attached shadow root).
 *
 * Models the careless server-side component renderer described in the advisory:
 * a request parameter is injected into the shadow root of a custom element,
 * the host node is then sanitized *in place* with SAFE_FOR_TEMPLATES, and the
 * result is serialized as declarative shadow DOM for the browser to rehydrate
 * (and for a template pass to evaluate).
 *
 * The same payload is also put in the light DOM as a control: the light-DOM
 * safety net strips it in every version, only the shadow copy survives on the
 * vulnerable build.
 *
 *   GET  /         -> liveness / version banner
 *   POST /render   -> form field `html` (or JSON {"html": "..."}),
 *                     returns the serialized component.
 */

const http = require('http');
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');

const PORT = Number(process.env.PORT || 8080);

const dom = new JSDOM('<!doctype html><html><body></body></html>');
const { window } = dom;
const DOMPurify = createDOMPurify(window);
const DOMPURIFY_VERSION = DOMPurify.version || 'unknown';
const JSDOM_VERSION = 'n/a';

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 200000) {
        req.destroy();
      }
    });
    req.on('end', () => resolve(data));
    req.on('error', () => resolve(data));
  });
}

function getParam(raw, contentType, name) {
  if ((contentType || '').includes('application/json')) {
    try {
      const parsed = JSON.parse(raw);
      return typeof parsed[name] === 'string' ? parsed[name] : '';
    } catch (_) {
      return '';
    }
  }
  return new URLSearchParams(raw).get(name) || '';
}

/* The sink: DOMPurify.sanitize(<node with an attached shadow root>,
 * {IN_PLACE: true, SAFE_FOR_TEMPLATES: true}). */
function renderComponent(userHtml) {
  const { document } = window;

  const host = document.createElement('div');
  host.setAttribute('class', 'ssr-component');

  // Control copy in the light DOM: reached by the post-walk safety net.
  const light = document.createElement('div');
  light.innerHTML = userHtml;
  host.appendChild(light);

  // The component's shadow root, filled with the same untrusted markup.
  const shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML = userHtml;

  DOMPurify.sanitize(host, { IN_PLACE: true, SAFE_FOR_TEMPLATES: true });

  return { shadow: host.shadowRoot.innerHTML, light: light.innerHTML };
}

function page(parts) {
  return [
    '<!doctype html>',
    '<html><head><meta charset="utf-8"><title>ssr component</title></head><body>',
    '<div class="ssr-component"><template shadowrootmode="open">' +
      parts.shadow +
      '</template></div>',
    '<div class="light-control">' + parts.light + '</div>',
    '</body></html>',
    '',
  ].join('\n');
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(
      'dompurify-harness dompurify=' +
        DOMPURIFY_VERSION +
        ' jsdom=' +
        JSDOM_VERSION +
        '\n'
    );
    return;
  }

  if (req.method === 'POST' && url.pathname === '/render') {
    const raw = await readBody(req);
    const html = getParam(raw, req.headers['content-type'], 'html');
    try {
      const parts = renderComponent(html);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-DOMPurify-Version': DOMPURIFY_VERSION,
      });
      res.end(page(parts));
    } catch (error) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('error: ' + String(error && error.message));
    }
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('not found\n');
});

server.listen(PORT, '0.0.0.0', () => {
  process.stdout.write(
    'listening on ' + PORT + ' (dompurify ' + DOMPURIFY_VERSION + ')\n'
  );
});
