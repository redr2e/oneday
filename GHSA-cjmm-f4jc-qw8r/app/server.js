'use strict';

/*
 * Minimal "comment preview" service that sanitizes user-supplied HTML with
 * DOMPurify (running under jsdom) before rendering it back to the page.
 *
 * The application configures DOMPurify with an ADD_ATTR predicate function
 * that allows link targets on anchors (href on <a>).  That predicate reaches
 * EXTRA_ELEMENT_HANDLING.attributeCheck inside DOMPurify.
 */

const http = require('node:http');
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');

const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

const ADD_ATTR = (name, tag) => tag === 'a' && name === 'href';

function renderPreview(clean) {
  return (
    '<!doctype html>\n' +
    '<html lang="en">\n' +
    '<head><meta charset="utf-8"><title>Comment preview</title></head>\n' +
    '<body>\n' +
    '<h1>Comment preview</h1>\n' +
    '<div class="comment">' + clean + '</div>\n' +
    '</body>\n' +
    '</html>\n'
  );
}

const server = http.createServer((req, res) => {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (_) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    res.end('bad request');
    return;
  }

  if (url.pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }

  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(
      '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">' +
        '<title>Comment preview</title></head><body>' +
        '<h1>Comment preview</h1>' +
        '<form action="/preview" method="get">' +
        '<textarea name="html" rows="4" cols="60"></textarea>' +
        '<button type="submit">Preview</button></form></body></html>\n'
    );
    return;
  }

  if (url.pathname === '/preview') {
    const dirty = url.searchParams.get('html') || '';
    let clean;
    try {
      clean = DOMPurify.sanitize(dirty, { ADD_ATTR });
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('sanitize failed');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(renderPreview(clean));
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('not found');
});

const port = Number(process.env.PORT || 3000);
server.listen(port, '0.0.0.0', () => {
  console.log('comment-preview listening on ' + port + ' (dompurify ' + DOMPurify.version + ')');
});
