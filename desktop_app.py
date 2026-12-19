"""CyberTool - Security Center: desktop launcher (Flask + pywebview)."""
from __future__ import annotations

import argparse
import html
import logging
import secrets
import sys
import threading
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path

import webview
from werkzeug.serving import make_server
from werkzeug.utils import redirect
from werkzeug.wrappers import Request, Response

APP_TITLE = "CyberTool - Security Center"
HOST = "127.0.0.1"
BACKGROUND = "#0b1220"
LOG_FILE = Path.home() / ".cybertool" / "cybertool.log"

log = logging.getLogger("cybertool")

# Injected into every page, so templates need no changes.
PAGE_JS = r"""
(() => {
  if (window.__appShell || !document.body) return;
  window.__appShell = true;

  const el = (tag, css, text) => {
    const node = document.createElement(tag);
    if (css) node.style.cssText = css;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const button = (text, onClick) => {
    const b = el('button', 'padding:9px 16px;margin-left:8px;border:0;border-radius:10px;'
      + 'background:#2563eb;color:#fff;font:600 14px sans-serif;cursor:pointer', text);
    b.onclick = onClick;
    return b;
  };

  // textContent only: scan data is never treated as HTML.
  const render = (value) => {
    if (value === null || typeof value !== 'object')
      return el('span', 'white-space:pre-wrap;word-break:break-word', String(value));
    const table = el('table', 'width:100%;border-collapse:collapse;margin:4px 0');
    for (const [key, item] of Object.entries(value)) {
      const row = table.insertRow();
      const head = Array.isArray(value) ? String(Number(key) + 1) : key.replace(/_/g, ' ');
      row.append(el('th', 'text-align:left;vertical-align:top;padding:6px 10px;'
        + 'color:#67e8f9;border:1px solid #334155', head));
      const cell = row.insertCell();
      cell.style.cssText = 'padding:6px 10px;border:1px solid #334155';
      cell.append(render(item));
    }
    return table;
  };


  // ---------- Loading screen ----------
  const style = el('style', '', `
    .cg-load{position:fixed;inset:0;z-index:100001;display:flex;flex-direction:column;align-items:center;
      justify-content:center;gap:16px;background:rgba(2,6,23,.93);color:#e2e8f0;font:14px 'Segoe UI',sans-serif;
      text-align:center;padding:20px}
    .cg-radar{position:relative;width:170px;height:170px;border-radius:50%;border:2px solid #22d3ee;
      box-shadow:0 0 40px #0891b2,inset 0 0 30px #0e7490;
      background:repeating-radial-gradient(circle,transparent 0 27px,rgba(34,211,238,.3) 28px 29px)}
    .cg-radar::before{content:'';position:absolute;inset:0;border-radius:50%;
      background:conic-gradient(transparent 270deg,rgba(34,211,238,.8));animation:cg-spin 1.6s linear infinite}
    .cg-radar::after{content:'\\1F6E1';position:absolute;inset:0;display:flex;align-items:center;
      justify-content:center;font-size:52px;animation:cg-pulse 1.4s ease-in-out infinite}
    .cg-bar{width:min(320px,70vw);height:6px;border-radius:9px;background:#1e293b;overflow:hidden}
    .cg-bar i{display:block;width:40%;height:100%;border-radius:9px;
      background:linear-gradient(90deg,#06b6d4,#8b5cf6);animation:cg-slide 1.3s ease-in-out infinite}
    @keyframes cg-spin{to{transform:rotate(360deg)}}
    @keyframes cg-pulse{50%{transform:scale(1.2)}}
    @keyframes cg-slide{from{transform:translateX(-100%)}to{transform:translateX(260%)}}
  `);
  document.head.append(style);

  const TIPS = [
    'Use a different password for every account.',
    'Turn on two-factor authentication wherever you can.',
    'Check the domain carefully before you log in.',
    'Keep your system and apps updated.',
    'Back up important files regularly.',
  ];
  const loaders = new Set();

  const showLoader = (title, onCancel) => {
    const screen = el('div');
    screen.className = 'cg-load';
    const bar = el('div');
    bar.className = 'cg-bar';
    bar.append(el('i'));
    const radar = el('div');
    radar.className = 'cg-radar';
    const time = el('div', 'color:#67e8f9', '0s');
    let tip = Math.floor(Math.random() * TIPS.length);
    const tipText = el('div', 'color:#94a3b8;max-width:420px', 'Tip: ' + TIPS[tip]);
    let seconds = 0;
    const timer = setInterval(() => {
      time.textContent = ++seconds + 's';
      if (seconds % 4 === 0) tipText.textContent = 'Tip: ' + TIPS[++tip % TIPS.length];
    }, 1000);
    const hide = () => { clearInterval(timer); screen.remove(); loaders.delete(hide); };
    screen.append(radar, el('h2', 'font-size:22px;margin:0', title), bar, time, tipText);
    if (onCancel) screen.append(button('Cancel', () => { hide(); onCancel(); }));
    document.body.append(screen);
    loaders.add(hide);
    return hide;
  };

  // Delay avoids a flash on pages that open instantly.
  let pending;
  const loadPage = () => {
    clearTimeout(pending);
    pending = setTimeout(() => showLoader('Loading, please wait...', () => window.stop()), 200);
  };
  window.addEventListener('pageshow', (e) => {
    if (e.persisted) { clearTimeout(pending); loaders.forEach((hide) => hide()); }
  });

  // Runs after the page's own handlers, so cancelled actions are skipped.
  window.addEventListener('click', (e) => {
    const link = e.target.closest('a[href]');
    if (!link || e.defaultPrevented || e.ctrlKey || link.hasAttribute('download')) return;
    const url = new URL(link.href, location.href);
    if (url.origin !== location.origin || url.hash) return;
    if (url.pathname.includes('pdf')) {  // downloads never leave the page
      const hide = showLoader('Preparing your report...');
      setTimeout(hide, 5000);
    } else {
      loadPage();
    }
  });
  window.addEventListener('submit', (e) => { if (!e.defaultPrevented) loadPage(); });

  // Scans started by the page's own JavaScript (POST requests).
  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input, options) => {
    if (String((options && options.method) || '').toUpperCase() !== 'POST')
      return nativeFetch(input, options);
    let hide;
    const wait = setTimeout(() => { hide = showLoader('Scanning...'); }, 400);
    return nativeFetch(input, options).finally(() => { clearTimeout(wait); if (hide) hide(); });
  };

  const showResult = async (url, title) => {
    const overlay = el('div', 'position:fixed;inset:0;z-index:100000;background:rgba(2,6,23,.8);'
      + 'display:flex;align-items:center;justify-content:center');
    const box = el('div', 'width:min(900px,92vw);max-height:86vh;overflow:auto;background:#0f172a;'
      + 'color:#e2e8f0;border:1px solid #334155;border-radius:16px;padding:20px;font:14px sans-serif');
    const body = el('div', 'margin-top:14px');
    const head = el('div', 'display:flex;align-items:center');
    head.append(el('h2', 'flex:1;font-size:20px', title),
      button('Refresh', () => { overlay.remove(); showResult(url, title); }),
      button('Close', () => overlay.remove()));
    box.append(head, body);
    overlay.append(box);
    document.body.append(overlay);
    const hide = showLoader('Running ' + title + '...', () => overlay.remove());
    try {
      const res = await fetch(url, { credentials: 'same-origin' });
      if (res.redirected) { location.assign(res.url); return; }
      const text = await res.text();
      let data;
      let isJson = true;
      try { data = JSON.parse(text); } catch (e) { isJson = false; }
      if (isJson) {
        body.replaceChildren(render(data));
      } else if (res.ok && /^\s*(<!doctype|<html)/i.test(text)) {
        location.assign(url);  // the route returns a full page: open it
        return;
      } else {
        body.replaceChildren(render(text || 'Empty response'));
      }
      if (!res.ok) body.prepend(el('div', 'color:#f87171', 'Server error: HTTP ' + res.status));
    } catch (err) {
      body.textContent = err.message;
    } finally {
      hide();
    }
  };

  document.addEventListener('click', (event) => {
    const link = event.target.closest('a[href]');
    if (!link) return;
    const url = new URL(link.href, location.href);
    if (url.origin === location.origin && url.pathname.startsWith('/api/')) {
      event.preventDefault();
      const heading = link.querySelector('h2');
      showResult(url.href, heading ? heading.textContent : 'Result');
    } else if (link.target === '_blank') {
      link.target = '_self';
    }
  }, true);

  document.querySelectorAll('form[target="_blank"]').forEach((f) => f.target = '_self');
  window.open = (url) => { if (url) location.assign(url); return null; };

  if (location.pathname !== '/') {
    const bar = el('div', 'position:fixed;right:18px;bottom:18px;z-index:99999');
    bar.append(button('\u2190 Back', () => history.back()),
      button('Home', () => { loadPage(); location.assign('/'); }));
    document.body.append(bar);
  }
})();
"""



def setup_logging(debug: bool) -> None:
    handlers: list[logging.Handler] = []
    if sys.stderr:  # None in windowed (--noconsole) builds
        handlers.append(logging.StreamHandler())
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(RotatingFileHandler(
            LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8"))
    except OSError:
        pass  # a read-only home folder must not stop the app
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers or [logging.NullHandler()],
    )
    # Request lines would write the session token into the log.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


class SessionGuard:
    """WSGI middleware: only this app's own window may use the server."""

    COOKIE = "cybertool_session"

    def __init__(self, wsgi_app, port: int, token: str):
        self.wsgi_app = wsgi_app
        self.host = f"{HOST}:{port}"
        self.token = token

    def _matches(self, value: str) -> bool:
        return secrets.compare_digest(value.encode(), self.token.encode())

    def __call__(self, environ, start_response):
        request = Request(environ)

        # Rejects DNS-rebinding attempts from web pages.
        if request.host != self.host:
            return Response("Forbidden", 403)(environ, start_response)

        # First load: swap the URL token for a cookie, then clean the URL.
        if request.path == "/" and self._matches(request.args.get("token", "")):
            response = redirect("/")
            response.set_cookie(self.COOKIE, self.token,
                                httponly=True, samesite="Lax")
            return response(environ, start_response)

        if not self._matches(request.cookies.get(self.COOKIE, "")):
            return Response("Forbidden", 403)(environ, start_response)

        return self.wsgi_app(environ, start_response)


class LocalServer:
    """Threaded Flask server on a random free port, with clean shutdown."""

    def __init__(self, flask_app):
        token = secrets.token_urlsafe(32)
        # threaded=True keeps the UI responsive while a long task runs.
        self._server = make_server(HOST, 0, flask_app, threaded=True)
        port = self._server.server_port
        self._server.app = SessionGuard(flask_app, port, token)
        self.url = f"http://{HOST}:{port}/?token={token}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="flask", daemon=True)

    def __enter__(self) -> "LocalServer":
        self._thread.start()
        log.info("Server listening on port %s", self._server.server_port)
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
        log.info("Server stopped")


def create_window(**content):
    return webview.create_window(
        title=APP_TITLE,
        width=1360,
        height=900,
        min_size=(1000, 700),
        background_color=BACKGROUND,
        text_select=True,  # lets users copy scan results
        **content,
    )


def show_error(details: str) -> None:
    create_window(html=(
        f"<body style='background:{BACKGROUND};color:#e5e7eb;"
        "font-family:sans-serif;padding:32px'>"
        "<h2>CyberTool could not start</h2>"
        f"<p>Log file: {html.escape(str(LOG_FILE))}</p>"
        f"<pre style='white-space:pre-wrap'>{html.escape(details)}</pre></body>"
    ))
    webview.start()


def main() -> int:
    parser = argparse.ArgumentParser(description=APP_TITLE)
    parser.add_argument("--debug", action="store_true",
                        help="verbose logs and web developer tools")
    args = parser.parse_args()
    setup_logging(args.debug)

    try:
        from app import app  # imported here so startup errors are shown
        server = LocalServer(app)
    except Exception:
        log.exception("Startup failed")
        show_error(traceback.format_exc())
        return 1

    # Allow report exports and other file downloads.
    if hasattr(webview, "settings"):
        webview.settings["ALLOW_DOWNLOADS"] = True
        # target="_blank" and popups stay inside the app.
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = False

    try:
        with server:
            window = create_window(url=server.url, confirm_close=True)
            window.events.loaded += lambda: window.evaluate_js(PAGE_JS)
            webview.start(debug=args.debug)
    except Exception:
        log.exception("Application crashed")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())