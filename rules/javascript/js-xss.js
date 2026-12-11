const express = require('express');
const escapeHtml = require('escape-html');
const DOMPurify = require('dompurify');
const app = express();

app.get('/search', (req, res) => {
  // ruleid: js-xss
  res.send(`<h1>Results for ${req.query.q}</h1>`);
});

app.get('/hello', function (req, res) {
  const name = req.query.name;
  // ruleid: js-xss
  res.status(200).send('<p>Hello ' + name + '</p>');
});

app.post('/comment', (req, res) => {
  const { body } = req.body;
  // ruleid: js-xss
  res.write('<div class="comment">' + body + '</div>');
  res.end();
});

function showTab() {
  const tab = decodeURIComponent(location.hash.slice(1));
  // ruleid: js-xss
  document.getElementById('title').innerHTML = 'Tab: ' + tab;
}

function showNext() {
  const next = new URLSearchParams(window.location.search).get('msg');
  // ruleid: js-xss
  document.body.insertAdjacentHTML('beforeend', next);
}

app.get('/search-safe', (req, res) => {
  // ok: js-xss
  res.send(`<h1>Results for ${escapeHtml(req.query.q)}</h1>`);
});

app.get('/api/user', (req, res) => {
  // ok: js-xss
  res.json({ name: req.query.name });
});

app.get('/page/:n', (req, res) => {
  const n = parseInt(req.params.n, 10);
  // ok: js-xss
  res.send('<p>Page ' + n + '</p>');
});

function showTabSafe() {
  const tab = decodeURIComponent(location.hash.slice(1));
  // ok: js-xss
  document.getElementById('title').textContent = 'Tab: ' + tab;
}

function renderBio(html) {
  const bio = new URLSearchParams(location.search).get('bio');
  // ok: js-xss
  document.getElementById('bio').innerHTML = DOMPurify.sanitize(bio);
}

app.get('/raw', async (req, res) => {
  const data = await fs.promises.readFile('/srv/uploads/' + req.query.name, 'utf8');
  // ok: js-xss
  res.send(data);
});

app.get('/proxy', async (req, res) => {
  const page = await axios.get(req.query.url);
  // ruleid: js-xss
  res.send(page.data);
});

app.get('/echo/:id', (req, res) => {
  // ok: js-xss
  res.send(req.params);
});

app.get('/search-json', (req, res) => {
  // ok: js-xss
  res.send({ q: req.query.q });
});

app.get('/keys/:a/:b', (req, res) => {
  const keys = Object.keys(req.params);
  // ok: js-xss
  res.send(keys.map((k) => [k, req.params[k]]));
});

app.get('/user/:name', (req, res) => {
  // ruleid: js-xss
  res.send(req.params.name);
});

app.get('/schema/:scope', (req, res) => {
  const result = generateSchema(req.params.scope);
  res.attachment('schema.graphql');
  // ok: js-xss
  res.send(result);
});

app.get('/export', (req, res) => {
  res.type('text/plain');
  // ok: js-xss
  res.send(req.query.text);
});

app.get('/export-html', (req, res) => {
  res.type('html');
  // ruleid: js-xss
  res.send(req.query.text);
});

// Ghost members API: Node's writeHead sets a non-HTML type first.
app.post('/members/checkout', (req, res) => {
  res.writeHead(404, {
    'Content-Type': 'text/plain;charset=UTF-8',
  });
  // ok: js-xss
  return res.end(`Could not find subscription ${req.body.subscription_id}`);
});

app.post('/members/checkout-html', (req, res) => {
  res.writeHead(404, { 'Content-Type': 'text/html' });
  // ruleid: js-xss
  return res.end(`Could not find subscription ${req.body.subscription_id}`);
});

app.get('/gift/:id/preview.png', (req, res) => {
  const png = renderGiftCard(req.params.id);
  res.set('Content-Type', 'image/png');
  // ok: js-xss
  res.send(png);
});

// A dialog object's body is the page's own DOM, not request data (Wagtail page-chooser-modal.js).
const pageChooser = function (modal, jsonData) {
  const initialPageResultsHtml = $('.page-results', modal.body).html();
  // ok: js-xss
  $('.page-results', modal.body).html(initialPageResultsHtml);
};

app.get('/badge', (req, res) => {
  const svg = makeBadge({ label: req.query.label, message: 'up' });
  res.type('image/svg+xml');
  // ok: js-xss
  res.send(svg);
});

app.get('/svg', (req, res) => {
  res.type('image/svg+xml');
  // ruleid: js-xss
  res.send(`<svg><text>${req.query.label}</text></svg>`);
});
