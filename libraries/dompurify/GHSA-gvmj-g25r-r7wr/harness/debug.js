'use strict';
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');
const win = new JSDOM('<!DOCTYPE html><html><body></body></html>').window;
const DOMPurify = createDOMPurify(win);

const payload = '<template><b>hi</b></template>';
console.log('version', DOMPurify.version);

let r = DOMPurify.sanitize(payload, { RETURN_DOM: true, SAFE_FOR_TEMPLATES: true });
console.log('RETURN_DOM+SAFE:', JSON.stringify(r.innerHTML), 'removed:', DOMPurify.removed.length);
for (const x of DOMPurify.removed) {
  console.log('  removed:', x.element ? x.element.nodeName : ('attr ' + x.attribute));
}

r = DOMPurify.sanitize(payload, { RETURN_DOM: true });
console.log('RETURN_DOM only:', JSON.stringify(r.innerHTML), 'removed:', DOMPurify.removed.length);
for (const x of DOMPurify.removed) {
  console.log('  removed:', x.element ? x.element.nodeName : ('attr ' + x.attribute));
}

r = DOMPurify.sanitize(payload, {});
console.log('string:', JSON.stringify(r));

const d2 = new JSDOM('<!DOCTYPE html><html><body><div id="root"></div></body></html>');
const w2 = d2.window;
const P2 = createDOMPurify(w2);
const c = w2.document.getElementById('root');
c.innerHTML = payload;
P2.sanitize(c, { IN_PLACE: true, SAFE_FOR_TEMPLATES: true });
console.log('IN_PLACE:', JSON.stringify(c.innerHTML), 'removed:', P2.removed.length);

// What does DOMParser give?
const dp = new win.DOMParser();
const doc = dp.parseFromString(payload, 'text/html');
console.log('DOMParser body:', JSON.stringify(doc.body.innerHTML));
console.log('template content:', JSON.stringify(doc.querySelector('template').content.textContent));
