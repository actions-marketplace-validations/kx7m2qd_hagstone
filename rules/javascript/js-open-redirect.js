const express = require('express');
const app = express();

app.get('/login', (req, res) => {
  // ... authenticate ...
  // ruleid: js-open-redirect
  res.redirect(req.query.next);
});

app.post('/logout', function (req, res) {
  const returnTo = req.body.returnTo || '/';
  // ruleid: js-open-redirect
  res.redirect(302, returnTo);
});

app.get('/out', (req, res) => {
  // ruleid: js-open-redirect
  res.writeHead(302, { Location: req.query.url });
  res.end();
});

app.get('/go', (req, res) => {
  // ruleid: js-open-redirect
  res.redirect(`${req.query.host}/welcome`);
});

app.get('/user/:id', (req, res) => {
  // ok: js-open-redirect
  res.redirect('/profile/' + req.params.id);
});

app.get('/docs', (req, res) => {
  // ok: js-open-redirect
  res.redirect(`https://docs.example.com/${encodeURIComponent(req.query.page)}`);
});

const TARGETS = { home: '/', billing: '/settings/billing' };
app.get('/jump', (req, res) => {
  // ok: js-open-redirect
  res.redirect(TARGETS.home);
});

app.get('/after-login', (req, res) => {
  // ok: js-open-redirect
  res.redirect('/dashboard');
});

// Directus: a storage disk lookup, not a Location header.
app.get('/assets/:id', async (req, res) => {
  // ok: js-open-redirect
  const disk = storage.location(req.query.storage);
  // ruleid: js-open-redirect
  res.location(req.query.next);
  res.sendStatus(302);
});

// Directus OAuth: the redirect is checked, then carried in a signed cookie.
app.get('/auth/login/:provider', (req, res) => {
  const redirect = resolveLoginRedirect(req.query.redirect, { provider: req.params.provider });
  // ok: js-open-redirect
  res.redirect(redirect);
});
app.get('/auth/login/:provider/callback', (req, res) => {
  const tokenData = verifyJWT(req.cookies.oauth2, getSecret());
  // ok: js-open-redirect
  res.redirect(tokenData.redirect);
  // ok: js-open-redirect
  res.redirect(303, `./callback?${new URLSearchParams(req.body)}`);
});

app.get('/local-template', (req, res) => {
  // ok: js-open-redirect
  res.redirect(`/user/${req.params.slug}/chats`);
});

app.get('/mounted', (req, res) => {
  // ok: js-open-redirect
  res.redirect(`${nconf.get('relative_path')}/groups/${req.params.slug}`);
});

app.get('/protocol-relative', (req, res) => {
  // ruleid: js-open-redirect
  res.redirect(`//${req.query.host}/x`);
});

app.get('/user-prefix', (req, res) => {
  // ruleid: js-open-redirect
  res.redirect(`${req.query.base}/home`);
});

// A Location header on a 201 Created response names the new resource; it doesn't redirect.
app.post('/files', (req, res) => {
  const saved = save(req.body);
  res.status(201);
  // ok: js-open-redirect
  res.set('Location', req.query.url);
  res.json(saved);
});

// A 3xx status still redirects, and so does a header with no status set before it.
app.post('/jump', (req, res) => {
  res.status(302);
  // ruleid: js-open-redirect
  res.set('Location', req.query.url);
  res.end();
});

app.get('/jump2', (req, res) => {
  // ruleid: js-open-redirect
  res.setHeader('Location', req.query.url);
  res.statusCode = 302;
  res.end();
});

// A 2xx status set in one branch doesn't cover a redirect made later in another.
app.get('/jump3', (req, res) => {
  if (req.query.ok) {
    res.status(200);
    res.json({});
    return;
  }
  // ruleid: js-open-redirect
  res.set('Location', req.query.url);
  res.status(302).end();
});

// Request data only after `?`: the site comes from configuration.
app.get('/dashboard', (req, res) => {
  const qs = new URLSearchParams(req.query).toString();
  // ok: js-open-redirect
  res.redirect(`${process.env.DASHBOARD_URL}${qs ? '?' + qs : ''}`);
});

// The query string can't carry the host, but the start of the URL still can.
app.get('/dashboard2', (req, res) => {
  const qs = new URLSearchParams(req.query).toString();
  // ruleid: js-open-redirect
  res.redirect(`${req.query.base}${qs ? '?' + qs : ''}`);
});
