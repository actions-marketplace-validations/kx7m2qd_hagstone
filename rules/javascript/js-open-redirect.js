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
