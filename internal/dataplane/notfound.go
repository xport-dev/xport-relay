// Copyright (c) 2026 HostAtlas Technologies LLC, an Akyros Labs subsidiary.
// SPDX-License-Identifier: BUSL-1.1

package dataplane

import (
	"io"
	"net/http"
	"strings"
)

// renderNotFound answers requests for session names (or BYOD domains)
// that are unknown or no longer registered. Browsers get the designed
// "share link not found" page on the inside-xPort look; API clients
// (curl, the CLI, health probes) keep the compact JSON error.
func renderNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept")
	if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"unknown or expired session"}`)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, notFoundPage)
}

// renderBadGateway answers when the sharing device is temporarily
// unreachable: no standing data connection could be acquired within the
// timeout, or the picked connection died before the request went out.
// Browsers get a designed page that retries automatically (the common
// case is a reconnecting client); API clients keep the compact JSON
// error.
func renderBadGateway(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Retry-After", "3")
	if r.Method != http.MethodGet || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"error":"client unreachable"}`)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(w, badGatewayPage)
}

// badGatewayPage mirrors the not-found page layout: dark brand header,
// centered status code, explanation and CTA — plus an automatic retry
// that reloads a few times while the sharing device reconnects.
const badGatewayPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<meta http-equiv="refresh" content="30">` +
	`<title>Share unreachable · xPort</title><style>` + notFoundCSS + `</style></head><body>` +
	`<header class="h"><div class="c hrow">` +
	`<img src="https://cdn.xport.dev/logo/xport_logo_w.png" alt="xPort" class="logo">` +
	`<span class="exp"><i></i>Reconnecting</span></div></header>` +
	`<main class="c main"><div class="code">502</div>` +
	`<h1>The device sharing this link is<br>temporarily unreachable.</h1>` +
	`<p class="sub">It may be reconnecting to the network right now — this page retries automatically. ` +
	`If it stays unreachable, ask the person who shared it to start the share again.</p>` +
	`<a class="btn" href="https://xport.dev">Share your own files with xPort</a>` +
	`<p class="sub" id="rp" style="margin-top:18px;font-size:12.5px"></p></main>` +
	`<footer class="f"><div class="c frow">` +
	`<span>Shared with <a href="https://xport.dev" class="fb">xPort</a></span>` +
	`<a href="https://xport.dev" class="fm">xport.dev</a>` +
	`</div></footer><script>` + retryJS + `</script></body></html>`

// retryJS reloads the share on an escalating schedule (2s, 4s, 8s, 16s):
// short data-plane gaps (a recovering client rebuilds its connection
// pool in ~2s) heal on the first retry, longer network flaps stay
// covered for ~30s. Then it gives up with a note instead of an endless
// refresh loop. The meta refresh is the no-JS fallback on a long leash,
// removed here so it cannot cut the JS schedule short.
const retryJS = `(function(){
var m=document.querySelector('meta[http-equiv="refresh"]');if(m)m.remove();
var d=[2000,4000,8000,16000];
var n=Number(sessionStorage.getItem('xport-retry')||'0');
var rp=document.getElementById('rp');
if(n<d.length){sessionStorage.setItem('xport-retry',String(n+1));
if(rp)rp.textContent='Retrying automatically… (attempt '+(n+1)+'/'+d.length+')';
setTimeout(function(){location.reload()},d[n]);}
else{sessionStorage.removeItem('xport-retry');
if(rp)rp.textContent='Still unreachable after several retries — the share may have ended.';}})();`

// notFoundPage is the standalone "sharing endpoint not found" document:
// dark brand header with the red unavailable chip, a centered 404 code,
// an explanation and a CTA — same palette and type as the CLI share
// pages, so an expired share and a live share feel like one product.
const notFoundPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<title>Link not found · xPort</title><style>` + notFoundCSS + `</style></head><body>` +
	`<header class="h"><div class="c hrow">` +
	`<img src="https://cdn.xport.dev/logo/xport_logo_w.png" alt="xPort" class="logo">` +
	`<span class="exp"><i></i>Not available</span></div></header>` +
	`<main class="c main"><div class="code">404</div>` +
	`<h1>This share link has expired<br>or does not exist.</h1>` +
	`<p class="sub">Shared links are temporary — the owner may have stopped the share, ` +
	`or it reached its expiry. Check the link for typos, or ask the person who sent it to share it again.</p>` +
	`<a class="btn" href="https://xport.dev">Share your own files with xPort</a></main>` +
	`<footer class="f"><div class="c frow">` +
	`<span>Shared with <a href="https://xport.dev" class="fb">xPort</a></span>` +
	`<a href="https://xport.dev" class="fm">xport.dev</a>` +
	`</div></footer></body></html>`

// notFoundCSS mirrors the CLI sharepage tokens (same oklch palette and
// Space Grotesk / JetBrains Mono pairing) so the relay-rendered page is
// visually identical to the client-rendered share pages.
const notFoundCSS = `@font-face{font-family:'Space Grotesk';font-style:normal;font-weight:300 700;font-display:swap;` +
	`src:url('https://cdn.xport.dev/fonts/space-grotesk-latin.woff2') format('woff2')}` +
	`@font-face{font-family:'JetBrains Mono';font-style:normal;font-weight:400;font-display:swap;` +
	`src:url('https://cdn.xport.dev/fonts/jetbrains-mono-latin-400.woff2') format('woff2')}` +
	`*{box-sizing:border-box;margin:0}` +
	`html,body{height:100%}` +
	`body{background:oklch(0.975 0.004 255);color:oklch(0.17 0.025 255);` +
	`font-family:'Space Grotesk',ui-sans-serif,system-ui,sans-serif;-webkit-font-smoothing:antialiased;` +
	`display:flex;flex-direction:column;min-height:100%}` +
	`a{color:inherit;text-decoration:none}` +
	`.c{max-width:1080px;margin:0 auto;padding:0 24px;width:100%}` +
	`.h{background:oklch(0.17 0.025 255);color:#fff;border-bottom:1px solid oklch(0.32 0.03 255)}` +
	`.hrow{display:flex;align-items:center;justify-content:space-between;height:60px}` +
	`.logo{height:28px;width:auto}` +
	`.exp{display:inline-flex;align-items:center;gap:8px;font-family:'JetBrains Mono',ui-monospace,monospace;` +
	`font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:oklch(0.75 0.02 255)}` +
	`.exp i{width:7px;height:7px;border-radius:50%;background:oklch(0.63 0.19 25)}` +
	`.main{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;` +
	`text-align:center;padding:64px 24px;max-width:640px}` +
	`.code{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:13px;font-weight:500;` +
	`letter-spacing:0.14em;color:oklch(0.55 0.02 255);border:1px solid oklch(0.9 0.008 255);` +
	`background:#fff;padding:6px 12px;border-radius:6px}` +
	`.main h1{margin:22px 0 0;font-size:clamp(28px,4vw,38px);line-height:1.15;letter-spacing:-0.03em;font-weight:600}` +
	`.sub{margin-top:16px;font-size:15px;line-height:1.65;color:oklch(0.45 0.02 255)}` +
	`.btn{display:inline-flex;align-items:center;justify-content:center;margin-top:30px;height:44px;padding:0 20px;` +
	`border-radius:6px;background:oklch(0.17 0.025 255);color:#fff;font-size:14px;font-weight:600}` +
	`.btn:hover{filter:brightness(1.15)}` +
	`.f{border-top:1px solid oklch(0.92 0.006 255);background:#fff}` +
	`.frow{display:flex;align-items:center;justify-content:space-between;height:56px;` +
	`font-size:13px;color:oklch(0.45 0.02 255)}` +
	`.fb{text-decoration:underline;text-underline-offset:3px}`
