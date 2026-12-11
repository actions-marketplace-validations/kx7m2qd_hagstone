const express = require('express');
const serveIndex = require('serve-index');
const app = express();

// ruleid: js-directory-listing
app.use('/ftp', serveIndex('ftp', { icons: true }));
// ruleid: js-directory-listing
app.use('/support/logs', serveIndex('logs', { icons: true, view: 'details' }));
// ok: js-directory-listing
app.use('/assets', express.static('public'));
