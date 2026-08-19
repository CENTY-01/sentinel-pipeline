#!/usr/bin/env node
// serve.js — the entirety of the JS "backend" role in this project: a
// tiny static file server (no Express, no deps) that serves index.html
// and lets it fetch ../data/alerts.json directly (avoids CORS issues
// you'd hit opening index.html via file://).
//
// Usage: node serve.js [port]

const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.argv[2] || 5173;
const ROOT = __dirname;
const DATA_DIR = path.join(__dirname, '..', 'data');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};

function send(res, status, body, contentType) {
  res.writeHead(status, { 'Content-Type': contentType });
  res.end(body);
}

const server = http.createServer((req, res) => {
  let urlPath = decodeURIComponent(req.url.split('?')[0]);
  if (urlPath === '/') urlPath = '/index.html';

  // Serve data/alerts.json and data/report.md straight from ../data,
  // everything else from this directory.
  const isDataFile = urlPath === '/alerts.json' || urlPath === '/report.md';
  const filePath = isDataFile ? path.join(DATA_DIR, urlPath) : path.join(ROOT, urlPath);

  // Basic path-traversal guard.
  const base = isDataFile ? DATA_DIR : ROOT;
  if (!filePath.startsWith(base)) {
    send(res, 403, 'Forbidden', 'text/plain');
    return;
  }

  fs.readFile(filePath, (err, contents) => {
    if (err) {
      send(res, 404, `Not found: ${urlPath}`, 'text/plain');
      return;
    }
    const ext = path.extname(filePath);
    send(res, 200, contents, MIME[ext] || 'application/octet-stream');
  });
});

server.listen(PORT, () => {
  console.log(`[js-dashboard] Serving on http://localhost:${PORT}`);
  console.log(`[js-dashboard] Reading alerts from ${path.join(DATA_DIR, 'alerts.json')}`);
});
