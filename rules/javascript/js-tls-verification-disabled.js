const https = require('https');
const tls = require('tls');

// ruleid: js-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });

function mail(options) {
  options.tls = {
    // ruleid: js-tls-verification-disabled
    rejectUnauthorized: false,
  };
}

function patch(options) {
  // ruleid: js-tls-verification-disabled
  options.rejectUnauthorized = false;
}

// ruleid: js-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

// ok: js-tls-verification-disabled
const strict = new https.Agent({ rejectUnauthorized: true });

// ok: js-tls-verification-disabled
const fromConfig = new https.Agent({ rejectUnauthorized: config.verifyTls });

// ok: js-tls-verification-disabled
const own = tls.connect({ host: 'db', ca: caCert });
