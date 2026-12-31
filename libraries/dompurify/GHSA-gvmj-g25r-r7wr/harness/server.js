'use strict';

/*
 * Minimal HTTP wrapper around DOMPurify.
 *
 * A careless application sanitizes user-controlled HTML with both
 * SAFE_FOR_TEMPLATES: true and a DOM output mode (RETURN_DOM / RETURN_DOM_FRAGMENT /
 * IN_PLACE), then hands the resulting DOM to a template engine that reads
 * <template> content. This harness does exactly that and echoes what is left
 * inside the first <template> after the DOM's normalize() step (the step
 * template engines routinely perform).
 */

const http = require('http');
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');

const baseWindow = new JSDOM('<!DOCTYPE html><html><body></body></html>').window;
const DOMPurify = createDOMPurify(baseWindow);

const MAX_BODY = 1024 * 1024;

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function describeTemplate(root) {
  let tmpl = null;
  if (root && typeof root.querySelector === 'function') {
    tmpl = root.querySelector('template');
  }
  if (!tmpl) {
    return { template_found: false, template_text: null, template_nodes: [] };
  }
  // Template engines routinely normalize() before reading template content.
  tmpl.content.normalize();
  const nodes = Array.from(tmpl.content.childNodes).map((n) => n.nodeValue);
  return {
    template_found: true,
    template_text: tmpl.content.textContent,
    template_nodes: nodes,
  };
}

function serializeRoot(root) {
  if (!root) return '';
  if (root.nodeType === 11) {
    const div = baseWindow.document.createElement('div');
    div.appendChild(root.cloneNode(true));
    return div.innerHTML;
  }
  if (root.innerHTML !== undefined) return root.innerHTML;
  return String(root);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    console.log('REQ ' + req.method + ' ' + req.url + ' len=' + (req.headers['content-length'] || 'none') + ' te=' + (req.headers['transfer-encoding'] || 'none'));

    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('DOMPurify SAFE_FOR_TEMPLATES harness\nversion=' + DOMPurify.version + '\n');
      return;
    }

    if (req.method === 'POST' && url.pathname === '/sanitize') {
      const html = await readBody(req);
      const mode = (url.searchParams.get('mode') || 'return_dom').toLowerCase();
      const result = { mode, version: DOMPurify.version, input_length: html.length };

      if (mode === 'return_dom_fragment') {
        const frag = DOMPurify.sanitize(html, {
          RETURN_DOM: true,
          RETURN_DOM_FRAGMENT: true,
          SAFE_FOR_TEMPLATES: true,
        });
        Object.assign(result, describeTemplate(frag));
        result.sanitized_html = serializeRoot(frag);
      } else if (mode === 'in_place') {
        const dom = new JSDOM(
          '<!DOCTYPE html><html><body><div id="root"></div></body></html>'
        );
        const w = dom.window;
        const P = createDOMPurify(w);
        const container = w.document.getElementById('root');
        container.innerHTML = html;
        P.sanitize(container, { IN_PLACE: true, SAFE_FOR_TEMPLATES: true });
        Object.assign(result, describeTemplate(container));
        result.sanitized_html = container.innerHTML;
      } else {
        const clean = DOMPurify.sanitize(html, {
          RETURN_DOM: true,
          SAFE_FOR_TEMPLATES: true,
        });
        Object.assign(result, describeTemplate(clean));
        result.sanitized_html = serializeRoot(clean);
      }

      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(result));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found\n');
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('error: ' + (err && err.message ? err.message : String(err)) + '\n');
  }
});

const port = Number(process.env.PORT || 8080);
server.listen(port, '0.0.0.0', () => {
  console.log('harness listening on ' + port + ' dompurify ' + DOMPurify.version);
});
