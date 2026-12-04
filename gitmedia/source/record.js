// Records the Ladon showcase as timestamped JPEG frames + caption cues.
// Works with either the playwright or the playwright-core package; set
// CHROME_PATH to use an installed Chrome instead of Playwright's browser.
let chromium;
try { ({ chromium } = require('playwright')); } catch { ({ chromium } = require('playwright-core')); }
const fs = require('fs');
const path = require('path');

const BASE = (process.env.LADON_URL || 'http://127.0.0.1:8080').replace(/\/$/, '');
const OUT = process.env.REC_OUT || path.join(__dirname, '..', 'work', 'rec');
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(path.join(OUT, 'frames'), { recursive: true });

const CURSOR = `
(() => {
  const install = () => {
    if (document.getElementById('__cur')) return;
    const c = document.createElement('div');
    c.id = '__cur';
    c.innerHTML = '<svg width="26" height="26" viewBox="0 0 24 24"><path d="M4 2 L4 20 L9 15 L12.5 22 L15.5 20.6 L12 13.8 L19 13.8 Z" fill="#111" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    Object.assign(c.style, { position: 'fixed', left: (window.__cx||-50)+'px', top: (window.__cy||-50)+'px', zIndex: 2147483647, pointerEvents: 'none', transform: 'translate(-3px,-2px)', filter: 'drop-shadow(0 2px 3px rgba(0,0,0,.35))' });
    document.documentElement.appendChild(c);
    const r = document.createElement('div');
    r.id = '__ring';
    Object.assign(r.style, { position: 'fixed', width: '34px', height: '34px', marginLeft: '-17px', marginTop: '-17px', borderRadius: '50%', border: '3px solid rgba(59,130,246,.9)', zIndex: 2147483646, pointerEvents: 'none', opacity: 0, transform: 'scale(.4)', transition: 'opacity .45s ease, transform .45s ease' });
    document.documentElement.appendChild(r);
    document.addEventListener('mousemove', e => { window.__cx = e.clientX; window.__cy = e.clientY; c.style.left = e.clientX + 'px'; c.style.top = e.clientY + 'px'; }, true);
    document.addEventListener('mousedown', e => { r.style.transition = 'none'; r.style.left = e.clientX + 'px'; r.style.top = e.clientY + 'px'; r.style.opacity = 1; r.style.transform = 'scale(.4)'; requestAnimationFrame(() => { r.style.transition = 'opacity .5s ease, transform .5s ease'; r.style.opacity = 0; r.style.transform = 'scale(1.4)'; }); }, true);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install); else install();
})();`;

(async () => {
  const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {});
  const ctx = await browser.newContext({ viewport: { width: 1600, height: 900 }, deviceScaleFactor: 1.2 });
  await ctx.addInitScript(CURSOR);
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);

  const frames = [];
  let t0 = null;
  cdp.on('Page.screencastFrame', async (f) => {
    const ts = f.metadata.timestamp;
    if (t0 === null) t0 = ts;
    const name = `f${String(frames.length).padStart(5, '0')}.jpg`;
    fs.writeFileSync(path.join(OUT, 'frames', name), Buffer.from(f.data, 'base64'));
    frames.push({ name, t: ts - t0 });
    try { await cdp.send('Page.screencastFrameAck', { sessionId: f.sessionId }); } catch {}
  });
  const startCast = () => cdp.send('Page.startScreencast', { format: 'jpeg', quality: 92, maxWidth: 1920, maxHeight: 1080, everyNthFrame: 1 });

  const wall0 = Date.now();
  const now = () => (Date.now() - wall0) / 1000;
  const cues = [];
  const cap = (text) => { cues.push({ t: now(), text }); console.log(now().toFixed(1), text); };
  const sleep = (ms) => page.waitForTimeout(ms);
  let mx = 800, my = 450;
  const moveTo = async (x, y, steps = 28) => { await page.mouse.move(x, y, { steps }); mx = x; my = y; };
  const moveToSel = async (sel, steps = 28) => {
    const el = page.locator(sel).first();
    await el.scrollIntoViewIfNeeded();
    const b = await el.boundingBox();
    await moveTo(b.x + Math.min(b.width / 2, 60), b.y + b.height / 2, steps);
  };
  const click = async (sel, pause = 350) => { await moveToSel(sel); await sleep(pause); await page.locator(sel).first().click(); };
  const navTo = async (label) => { await click(`nav[aria-label=Main] >> text=${label}`); await sleep(900); };
  const wheel = async (dy, n = 12, gap = 40) => { for (let i = 0; i < n; i++) { await page.mouse.wheel(0, dy / n); await sleep(gap); } };
  const fadeBlack = async (ms = 500) => {
    await page.evaluate((ms) => { const d = document.createElement('div'); d.id = '__fade'; Object.assign(d.style, { position: 'fixed', inset: 0, background: '#0b0d12', opacity: 0, zIndex: 2147483640, transition: `opacity ${ms}ms ease` }); document.documentElement.appendChild(d); requestAnimationFrame(() => d.style.opacity = 1); }, ms);
    await sleep(ms + 80);
  };
  const card = async (file) => {
    await page.goto('file://' + path.join(__dirname, file));
    await page.mouse.move(-40, -40);
    await page.waitForFunction(() => window.__done === true, null, { timeout: 60000 });
  };

  // Paint something before starting the cast so frame 0 is the title.
  await page.goto('file://' + path.join(__dirname, 'title.html') + '?hold');
  await startCast();

  // ---- Title
  await card('title.html');
  await fadeBlack(450);

  // ---- Terminal
  cap('Any Hugging Face client works — just point HF_ENDPOINT at your server');
  await page.goto('file://' + path.join(__dirname, 'terminal.html'));
  await page.mouse.move(-40, -40);
  await page.waitForFunction(() => window.__stage >= 1, null, { timeout: 60000 });
  cap('Stock huggingface_hub: whoami, snapshot_download, create_repo, upload_folder');
  await page.waitForFunction(() => window.__done === true, null, { timeout: 60000 });
  await fadeBlack(450);

  // ---- Login
  await page.evaluate(() => localStorage.clear()).catch(() => {});
  await page.goto(BASE + '/');
  await page.waitForSelector('#login-username');
  await page.mouse.move(800, 700);
  cap('Sign in with a local account — or single sign-on through OpenID Connect');
  await sleep(500);
  await click('#login-username', 150);
  await page.keyboard.type('admin', { delay: 90 });
  await click('#login-password', 150);
  await page.keyboard.type('admin123', { delay: 80 });
  await sleep(250);
  await click('button[type=submit]', 200);
  await page.waitForSelector('nav[aria-label=Main]');
  await sleep(700);

  // ---- Dashboard
  cap('The dashboard shows live repository, storage and download figures');
  await moveTo(1100, 300, 30);
  await sleep(1800);
  cap('Content-addressed storage: identical weights are stored once, across repos');
  await moveTo(560, 560, 30);
  await sleep(1500);
  await wheel(520, 14, 45);
  await sleep(1600);
  await wheel(-520, 8, 30);

  // ---- Repositories
  await navTo('Repositories');
  cap('Models, datasets and spaces live side by side, public or private');
  await moveTo(1000, 520, 30);
  await sleep(1800);
  cap('Filter by type, or search across every repository');
  await click('main button:has-text("Datasets")', 250);
  await sleep(1100);
  await click('main button:has-text("Models")', 250);
  await sleep(900);
  await click('main input[placeholder^="Search"]', 200);
  await page.keyboard.type('drone', { delay: 110 });
  await sleep(1400);

  // ---- Repository detail
  await click('main >> text=ml-research/yolo-v8-drone', 300);
  await page.waitForSelector('text=Use with clients');
  await sleep(600);
  cap('Every file with its size — large weights go through the Git LFS protocol');
  await moveTo(560, 760, 30);
  await sleep(2200);
  cap('Copy-ready snippets for Python, the hf CLI and git');
  await click('main button:has-text("Use with clients")', 250);
  await sleep(1200);
  await wheel(380, 10, 45);
  await sleep(1600);
  await wheel(-380, 6, 30);
  cap('Admins grant per-repository access to groups');
  await click('main button:has-text("Access")', 250);
  await sleep(2400);

  // ---- APT
  await navTo('APT');
  cap('It also serves Debian and Ubuntu packages, with GPG-signed indexes');
  await moveTo(900, 420, 30);
  await sleep(2000);
  await click('main >> text=internal >> nth=0', 300);
  await sleep(900);
  cap('Upload .deb files and point apt at it — one line per machine');
  await moveTo(1000, 330, 30);
  await sleep(1400);
  await wheel(420, 12, 45);
  await sleep(2000);

  // ---- Settings: remotes
  await navTo('Settings');
  await click('main button:has-text("Remotes")', 250);
  await sleep(600);
  cap('Pull-through caches mirror huggingface.co or an Ubuntu archive on demand');
  await moveTo(1150, 560, 30);
  await sleep(2600);

  // ---- Transfer
  await click('main button:has-text("Transfer")', 250);
  await sleep(600);
  cap('Air-gapped transfer: export delta bundles, carry them across, import');
  await moveTo(820, 560, 30);
  await sleep(2600);

  // ---- SSO
  await click('main button:has-text("Single sign-on")', 250);
  await sleep(600);
  cap('Single sign-on presets for Keycloak, Authentik or any OIDC provider');
  await moveTo(1150, 300, 30);
  await sleep(2200);

  // ---- Users & groups & tokens
  await click('main button:has-text("Users")', 250);
  await sleep(600);
  cap('Users, groups and scoped API tokens decide who can read, write or delete');
  await moveTo(900, 500, 30);
  await sleep(1700);
  await click('main button:has-text("Groups")', 250);
  await sleep(1500);
  await click('main button:has-text("API tokens")', 250);
  await sleep(1500);

  // ---- Branding
  await click('main button:has-text("Branding")', 250);
  await sleep(600);
  cap('Make it yours: name, logo, accent colour and three built-in themes');
  await click('main [aria-checked] >> text=Junkyard', 300);
  await sleep(700);
  await click('main button:has-text("Save branding")', 300);
  await sleep(1300);
  await wheel(-900, 10, 30);
  await sleep(500);
  await moveTo(700, 300, 30);
  await sleep(1200);
  cap('Light or dark, per user');
  await click('header button[aria-label^="Switch to"]', 300);
  await sleep(900);
  await navTo('Dashboard');
  await sleep(1800);
  await fadeBlack(500);

  // ---- Outro
  cues.push({ t: now(), text: '' });
  await card('outro.html');
  await sleep(300);

  await cdp.send('Page.stopScreencast');
  const end = now();
  // wall clock vs frame clock: screencast timestamps are wall-clock seconds, aligned by first frame.
  fs.writeFileSync(path.join(OUT, 'frames.json'), JSON.stringify({ frames, end, castStartWall: null }, null, 1));
  fs.writeFileSync(path.join(OUT, 'cues.json'), JSON.stringify(cues, null, 1));
  // Reset branding so the instance looks neutral again for re-runs.
  await browser.close();
})();
