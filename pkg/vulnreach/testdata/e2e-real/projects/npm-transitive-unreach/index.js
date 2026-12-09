// Same express and the same lockfile, but no body parsing and no query parsing: the app only
// serves static files, so nothing reaches qs.parse.
const express = require('express');

const files = express.static('public');
require('http').createServer((req, res) => files(req, res, () => { res.statusCode = 404; res.end(); })).listen(3000);
