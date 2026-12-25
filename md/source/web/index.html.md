# `web/index.html`

- SHA-256: `fde4d738f0b11c828595635c9c172b8212c6498c2b7bb87a0a7a2c7280341083`
- EOL: `lf`

````html
<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="token" content="__TOKEN__">
<title>Tapline</title>
<link rel="icon" href="/static/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/style.css">
</head>
<body>
<header id="top">
  <div class="brand"><img src="/static/icon.svg" alt="" width="22" height="22"><b>Tapline</b></div>
  <div class="transport" id="transport"></div>
  <div class="capname" id="capname"></div>
  <div class="live" id="live"></div>
  <div class="topright" id="topright"></div>
</header>
<nav id="nav" aria-label="主要功能"></nav>
<main id="main"></main>
<footer id="foot"></footer>
<div id="layer"></div>
<div id="toasts" role="status" aria-live="polite"></div>
<noscript>Tapline 需要啟用 JavaScript。</noscript>
<script src="/static/js/core.js"></script>
<script src="/static/js/charts.js"></script>
<script src="/static/js/packets.js"></script>
<script src="/static/js/pages.js"></script>
<script src="/static/js/main.js"></script>
</body>
</html>

````
