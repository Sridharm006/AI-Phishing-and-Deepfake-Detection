/* ================================================================
   AEGIS AI — Frontend Engine
   Matrix canvas, particles, boot sequence, animations
   ================================================================ */

// ════════════════════════════════════════════════════════════
// MATRIX RAIN CANVAS
// ════════════════════════════════════════════════════════════
(function initMatrix() {
  const canvas = document.getElementById('matrix-canvas');
  const ctx = canvas.getContext('2d');
  let cols, drops;

  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$%^&*<>{}アイウエオカキクケコサシスセソタチツテト';

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    cols = Math.floor(canvas.width / 18);
    drops = Array(cols).fill(1);
  }

  function draw() {
    ctx.fillStyle = 'rgba(3,8,16,0.05)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.font = '13px "Share Tech Mono"';

    for (let i = 0; i < drops.length; i++) {
      const ch = chars[Math.floor(Math.random() * chars.length)];
      const bright = Math.random() > 0.95;
      ctx.fillStyle = bright ? '#ffffff' : `rgba(0,255,136,${0.2 + Math.random() * 0.5})`;
      ctx.fillText(ch, i * 18, drops[i] * 18);
      if (drops[i] * 18 > canvas.height && Math.random() > 0.975) drops[i] = 0;
      drops[i]++;
    }
  }

  resize();
  window.addEventListener('resize', resize);
  setInterval(draw, 45);
})();

// ════════════════════════════════════════════════════════════
// PARTICLE SYSTEM
// ════════════════════════════════════════════════════════════
(function initParticles() {
  const canvas = document.getElementById('particle-canvas');
  const ctx = canvas.getContext('2d');
  let particles = [];
  const MAX = 60;

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
  }

  class Particle {
    constructor() { this.reset(); }
    reset() {
      this.x = Math.random() * canvas.width;
      this.y = Math.random() * canvas.height;
      this.vx = (Math.random() - 0.5) * 0.4;
      this.vy = (Math.random() - 0.5) * 0.4;
      this.r = Math.random() * 1.5 + 0.3;
      this.life = 1;
      this.decay = 0.002 + Math.random() * 0.003;
      this.color = Math.random() > 0.5 ? '0,255,136' : '0,212,255';
    }
    update() {
      this.x += this.vx;
      this.y += this.vy;
      this.life -= this.decay;
      if (this.life <= 0 || this.x < 0 || this.x > canvas.width || this.y < 0 || this.y > canvas.height) this.reset();
    }
    draw() {
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${this.color},${this.life * 0.6})`;
      ctx.fill();
    }
  }

  for (let i = 0; i < MAX; i++) particles.push(new Particle());

  // Draw connections
  function drawConnections() {
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 100) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(0,212,255,${(1 - dist / 100) * 0.08})`;
          ctx.lineWidth = 0.5;
          ctx.stroke();
        }
      }
    }
  }

  function animate() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    particles.forEach(p => { p.update(); p.draw(); });
    drawConnections();
    requestAnimationFrame(animate);
  }

  resize();
  window.addEventListener('resize', resize);
  animate();
})();

// ════════════════════════════════════════════════════════════
// BOOT SEQUENCE
// ════════════════════════════════════════════════════════════
const bootMessages = [
  { text: 'Loading threat intelligence database', type: 'ok' },
  { text: 'Initializing phishing pattern engine', type: 'ok' },
  { text: 'Compiling ML detection algorithms', type: 'ok' },
  { text: 'Connecting to URL reputation service', type: 'warn' },
  { text: 'Loading typosquatting dictionary (48k entries)', type: 'ok' },
  { text: 'Initializing email header parser', type: 'ok' },
  { text: 'Starting real-time threat monitor', type: 'ok' },
  { text: 'AEGIS AI SYSTEM READY', type: 'ok' },
];

const bootStatuses = [
  'INITIALIZING CORE ENGINE...',
  'LOADING THREAT DATABASE...',
  'COMPILING DETECTION RULES...',
  'CALIBRATING AI MODELS...',
  'RUNNING SYSTEM CHECKS...',
  'ESTABLISHING SECURE CHANNEL...',
  'SYSTEM ONLINE'
];

let bootProgress = 0;
const bootFill = document.getElementById('boot-fill');
const bootStatus = document.getElementById('boot-status');
const bootLog = document.getElementById('boot-log');

function addBootLog(msg, type) {
  const div = document.createElement('div');
  div.className = 'boot-log-line ' + type;
  div.textContent = msg;
  bootLog.appendChild(div);
  bootLog.scrollTop = bootLog.scrollHeight;
}

function bootStep(i) {
  if (i >= bootMessages.length) {
    bootProgress = 100;
    bootFill.style.width = '100%';
    bootStatus.textContent = 'SYSTEM ONLINE';
    setTimeout(() => {
      document.getElementById('boot-screen').classList.add('hidden');
      const app = document.getElementById('app');
      app.classList.add('visible');
    }, 700);
    return;
  }

  const pct = Math.round(((i + 1) / bootMessages.length) * 100);
  bootFill.style.width = pct + '%';
  bootStatus.textContent = bootStatuses[Math.min(i, bootStatuses.length - 1)];
  addBootLog(bootMessages[i].text, bootMessages[i].type);
  setTimeout(() => bootStep(i + 1), 200 + Math.random() * 200);
}

setTimeout(() => bootStep(0), 600);

// ════════════════════════════════════════════════════════════
// TAB SWITCHING
// ════════════════════════════════════════════════════════════
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
  });
});

// ════════════════════════════════════════════════════════════
// SCAN OVERLAY
// ════════════════════════════════════════════════════════════
const scanMsgs = {
  email: [
    'Parsing email headers...',
    'Checking sender domain...',
    'Extracting embedded URLs...',
    'Running phishing keyword scan...',
    'Analyzing urgency indicators...',
    'Checking for sender spoofing...',
    'Scoring threat level...',
    'Analysis complete.'
  ],
  url: [
    'Parsing URL structure...',
    'Checking domain reputation...',
    'Detecting typosquatting...',
    'Analyzing subdomains...',
    'Checking TLD classification...',
    'Scoring threat level...',
    'Analysis complete.'
  ],
  text: [
    'Tokenizing content...',
    'Detecting social engineering...',
    'Scanning for malware indicators...',
    'Checking for data exfiltration patterns...',
    'Scoring threat level...',
    'Analysis complete.'
  ]
};

let scanLogInterval;

function showScanOverlay(type) {
  const overlay = document.getElementById('scan-overlay');
  const title = document.getElementById('so-title');
  const sub = document.getElementById('so-sub');
  const log = document.getElementById('so-log');
  const fill = document.getElementById('sop-fill');

  overlay.classList.add('active');
  log.innerHTML = '';

  const msgs = scanMsgs[type] || scanMsgs.email;
  let msgIdx = 0;

  title.textContent = 'SCANNING';
  sub.textContent = 'Initializing detection engine...';
  fill.style.width = '0%';

  scanLogInterval = setInterval(() => {
    if (msgIdx < msgs.length) {
      const div = document.createElement('div');
      div.className = 'boot-log-line ok';
      div.textContent = msgs[msgIdx];
      log.appendChild(div);
      log.scrollTop = log.scrollHeight;
      fill.style.width = ((msgIdx + 1) / msgs.length * 90) + '%';
      sub.textContent = msgs[msgIdx];
      msgIdx++;
    }
  }, 300);
}

function hideScanOverlay() {
  clearInterval(scanLogInterval);
  const fill = document.getElementById('sop-fill');
  fill.style.width = '100%';
  setTimeout(() => {
    document.getElementById('scan-overlay').classList.remove('active');
  }, 400);
}

// ════════════════════════════════════════════════════════════
// TOAST
// ════════════════════════════════════════════════════════════
function showToast(msg, icon = '✅') {
  const toast = document.getElementById('toast');
  document.getElementById('toast-icon').textContent = icon;
  document.getElementById('toast-msg').textContent = msg;
  toast.classList.add('show');
  setTimeout(() => toast.classList.remove('show'), 3000);
}

// ════════════════════════════════════════════════════════════
// THREAT METER UPDATE
// ════════════════════════════════════════════════════════════
function updateThreatMeter(riskColor) {
  const bars = document.querySelectorAll('.tm-bar');
  const tm = document.getElementById('tm-text');
  const levelMap = {
    critical: { active: 5, color: '#ff2255', text: 'CRITICAL' },
    high:     { active: 4, color: '#ff6b35', text: 'HIGH' },
    medium:   { active: 3, color: '#ffd60a', text: 'ELEVATED' },
    low:      { active: 2, color: '#3dd6f5', text: 'LOW' },
    safe:     { active: 1, color: '#00ff88', text: 'NOMINAL' },
  };
  const cfg = levelMap[riskColor] || levelMap.safe;
  bars.forEach((b, i) => {
    b.style.background = i < cfg.active ? cfg.color : 'rgba(255,255,255,0.08)';
    b.style.boxShadow = i < cfg.active ? `0 0 6px ${cfg.color}` : 'none';
  });
  tm.textContent = cfg.text;
  tm.style.color = cfg.color;
}

// ════════════════════════════════════════════════════════════
// DISPLAY RESULTS (with full animations)
// ════════════════════════════════════════════════════════════
function displayResults(data) {
  const placeholder = document.getElementById('results-placeholder');
  const content = document.getElementById('results-content');

  // Transition out placeholder
  placeholder.style.transition = 'opacity 0.3s ease, transform 0.3s ease';
  placeholder.style.opacity = '0';
  placeholder.style.transform = 'scale(0.95)';

  setTimeout(() => {
    placeholder.style.display = 'none';
    content.style.display = 'block';
    content.style.opacity = '0';
    content.style.transform = 'translateY(10px)';
    content.style.transition = 'opacity 0.4s ease, transform 0.4s ease';
    setTimeout(() => {
      content.style.opacity = '1';
      content.style.transform = 'none';
    }, 50);
  }, 300);

  // Verdict block
  const vBlock = document.getElementById('verdict-block');
  vBlock.className = 'verdict-block risk-' + data.risk_color;

  const emojis = { critical:'🔴', high:'🟠', medium:'🟡', low:'🔵', safe:'🟢' };
  document.getElementById('v-emoji').textContent = emojis[data.risk_color] || '⚪';
  document.getElementById('v-main').textContent = data.verdict;
  document.getElementById('v-meta').textContent = `RISK: ${data.risk_level}  ·  ${data.analysis_type || 'ANALYSIS'}`;

  // Score arc animation
  const arc = document.getElementById('score-arc');
  const numEl = document.getElementById('vs-num');
  const score = Math.min(100, data.score || 0);
  const circumference = 226.2;
  const offset = circumference - (score / 100) * circumference;

  const riskColors = {
    critical: '#ff2255', high: '#ff6b35', medium: '#ffd60a',
    low: '#3dd6f5', safe: '#00ff88'
  };
  arc.style.stroke = riskColors[data.risk_color] || '#00ff88';

  setTimeout(() => { arc.style.strokeDashoffset = offset; }, 200);

  // Count up score
  let cur = 0;
  const step = Math.ceil(score / 40);
  const timer = setInterval(() => {
    cur = Math.min(cur + step, score);
    numEl.textContent = cur;
    if (cur >= score) clearInterval(timer);
  }, 30);

  // Confidence
  const conf = data.confidence || 0;
  document.getElementById('cbr-pct').textContent = conf + '%';
  setTimeout(() => { document.getElementById('cbr-fill').style.width = conf + '%'; }, 300);

  // Indicators
  const igrid = document.getElementById('indicator-grid');
  igrid.innerHTML = '';
  const indicators = data.indicators || [];
  if (indicators.length > 0) {
    indicators.forEach((ind, i) => {
      const tag = document.createElement('div');
      tag.className = 'indicator-tag';
      tag.textContent = ind;
      tag.style.animationDelay = (i * 0.08) + 's';
      igrid.appendChild(tag);
    });
  } else {
    igrid.innerHTML = '<span style="font-family:var(--font-mono);font-size:11px;color:var(--green);">✓ No threat indicators found</span>';
  }

  // Findings
  const flist = document.getElementById('findings-list');
  flist.innerHTML = '';
  (data.findings || ['No findings.']).forEach((f, i) => {
    const div = document.createElement('div');
    div.className = 'finding-item';
    div.style.animationDelay = (i * 0.06) + 's';
    if (f.includes('✅') || f.toLowerCase().includes('trusted') || f.toLowerCase().includes('safe')) {
      div.classList.add('safe');
    }
    div.textContent = f;
    flist.appendChild(div);
  });

  // Recommendation
  document.getElementById('rc-text').textContent = data.recommendation || '';

  // Update threat meter
  updateThreatMeter(data.risk_color);

  // Show toast
  const toastMap = {
    critical: ['🚨 CRITICAL THREAT DETECTED', '🚨'],
    high: ['⚠️ HIGH RISK — Likely Malicious', '⚠️'],
    medium: ['⚡ Suspicious content found', '⚡'],
    low: ['ℹ️ Low risk — Stay cautious', 'ℹ️'],
    safe: ['✅ Content appears safe', '✅'],
  };
  const [tmsg, ticon] = toastMap[data.risk_color] || ['Scan complete', '✅'];
  setTimeout(() => showToast(tmsg, ticon), 600);

  // Update history panel
  updateStats();
}

// ════════════════════════════════════════════════════════════
// API SCAN FUNCTIONS
// ════════════════════════════════════════════════════════════
async function scanEmail() {
  const body = document.getElementById('email-body').value.trim();
  if (!body) { showToast('Please paste email content first', '⚠️'); return; }

  showScanOverlay('email');
  try {
    const res = await fetch('/scan/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email_text: body,
        subject: document.getElementById('email-subject').value,
        sender: document.getElementById('email-sender').value
      })
    });
    const data = await res.json();
    hideScanOverlay();
    displayResults(data);
  } catch (err) {
    hideScanOverlay();
    showToast('Scan failed: ' + err.message, '❌');
  }
}

async function scanURL() {
  const url = document.getElementById('url-input').value.trim();
  if (!url) { showToast('Please enter a URL to scan', '⚠️'); return; }

  showScanOverlay('url');
  try {
    const res = await fetch('/scan/url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const data = await res.json();
    hideScanOverlay();
    displayResults(data);
  } catch (err) {
    hideScanOverlay();
    showToast('Scan failed: ' + err.message, '❌');
  }
}

async function scanText() {
  const text = document.getElementById('text-input').value.trim();
  if (!text) { showToast('Please enter text to analyze', '⚠️'); return; }

  showScanOverlay('text');
  try {
    const res = await fetch('/scan/text', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text })
    });
    const data = await res.json();
    hideScanOverlay();
    displayResults(data);
  } catch (err) {
    hideScanOverlay();
    showToast('Scan failed: ' + err.message, '❌');
  }
}

// ════════════════════════════════════════════════════════════
// STATS UPDATE
// ════════════════════════════════════════════════════════════
async function updateStats() {
  try {
    const res = await fetch('/stats');
    const data = await res.json();
    animCount('stat-total', data.total_scans);
    animCount('stat-threats', data.threats_detected);
    animCount('stat-medium', data.medium_risk);
    animCount('stat-safe', data.safe_scans);
  } catch (e) {}
}

function animCount(id, target) {
  const el = document.getElementById(id);
  const current = parseInt(el.textContent) || 0;
  if (current === target) return;
  const diff = target - current;
  let step = 0;
  const t = setInterval(() => {
    step++;
    el.textContent = Math.round(current + (diff * step / 20));
    if (step >= 20) { el.textContent = target; clearInterval(t); }
  }, 30);
}

// ════════════════════════════════════════════════════════════
// HELPERS
// ════════════════════════════════════════════════════════════
function testURL(url) {
  document.getElementById('url-input').value = url;
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  document.querySelector('[data-tab="url"]').classList.add('active');
  document.getElementById('tab-url').classList.add('active');
  scanURL();
}

function clearEmail() {
  document.getElementById('email-body').value = '';
  document.getElementById('email-subject').value = '';
  document.getElementById('email-sender').value = '';
}
function clearURL() { document.getElementById('url-input').value = ''; }
function clearText() { document.getElementById('text-input').value = ''; }

function loadEmailExample() {
  document.getElementById('email-sender').value = '"PayPal Security" <noreply@paypa1-secure.net>';
  document.getElementById('email-subject').value = 'URGENT: Your PayPal account has been LIMITED — Verify Now!';
  document.getElementById('email-body').value = `Dear Valued Customer,

We have detected SUSPICIOUS ACTIVITY on your PayPal account. Your account access has been LIMITED until you verify your information immediately.

Your account will be PERMANENTLY SUSPENDED within 24 hours if you do not act now.

Click here to verify: http://paypa1-secure.net/verify?token=abc123&ref=email

You MUST provide:
• Your full name and date of birth
• Credit card number and CVV
• Social security number
• Current password

Failure to verify will result in legal action and account termination.

DO NOT share this email with anyone — this is a CONFIDENTIAL security matter.

PayPal Security Department`;
}

function loadTextExample() {
  document.getElementById('text-input').value = `URGENT: Your Microsoft computer is infected with a dangerous virus!

Call our Microsoft Certified Technicians IMMEDIATELY at 1-800-555-FAKE. 

DO NOT turn off your computer. Download and run this file now: system_fix.exe

We need your credit card details to verify your Windows license. We also accept iTunes gift cards or Google Play cards.

Do not tell anyone about this — our agents are watching your computer right now. Your personal files will be permanently deleted in 60 minutes if you don't call us immediately.

This is your FINAL WARNING.`;
}

// Enter key support
document.getElementById('url-input').addEventListener('keydown', e => { if (e.key === 'Enter') scanURL(); });

// Cursor trail effect
let mouseTrail = [];
document.addEventListener('mousemove', (e) => {
  mouseTrail.push({ x: e.clientX, y: e.clientY, life: 1 });
  if (mouseTrail.length > 8) mouseTrail.shift();
});

// Init
updateStats();

// ════════════════════════════════════════════════════════════
// AI TRAINING MODULE
// ════════════════════════════════════════════════════════════

async function loadMLStatus() {
  try {
    const res = await fetch('/ml/status');
    const data = await res.json();
    updateMLStatusUI(data.trained, data.meta);

    const dsRes = await fetch('/ml/dataset');
    const ds = await dsRes.json();
    const phish = ds.samples.filter(s => s.label === '1').length;
    const legit = ds.samples.filter(s => s.label === '0').length;
    document.getElementById('ds-total').textContent = ds.count;
    document.getElementById('ds-phish').textContent = phish;
    document.getElementById('ds-legit').textContent = legit;
  } catch (e) {}
}

function updateMLStatusUI(trained, meta) {
  const indicator = document.getElementById('mls-indicator');
  const title = document.getElementById('mls-title');
  const sub = document.getElementById('mls-sub');
  const badge = document.getElementById('mls-badge');

  if (trained && meta) {
    indicator.className = 'mls-indicator active';
    title.textContent = 'AI MODELS TRAINED & ACTIVE';
    sub.textContent = `Last trained: ${meta.trained_at} · ${meta.total_samples} samples · ${meta.features} features`;
    badge.textContent = 'ONLINE';
    badge.className = 'mls-badge online';

    // Update model accuracy cards
    const r = meta.results;
    if (r) {
      setModelCard('mc-nb-acc', r.naive_bayes);
      setModelCard('mc-rf-acc', r.random_forest);
      setModelCard('mc-lr-acc', r.logistic_regression);
      setModelCard('mc-ens-acc', r.ensemble);
    }
  } else {
    indicator.className = 'mls-indicator';
    title.textContent = 'MODELS NOT TRAINED';
    sub.textContent = 'Click "Train AI Models" to train on the phishing dataset';
    badge.textContent = 'OFFLINE';
    badge.className = 'mls-badge';
  }
}

function setModelCard(elId, result) {
  if (!result) return;
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = result.accuracy + '% ACC';
  el.classList.add('trained');
  el.title = `Precision: ${result.precision}% | Recall: ${result.recall}% | F1: ${result.f1}%`;
}

async function startTraining() {
  const btn = document.getElementById('btn-train');
  const btnText = document.getElementById('train-btn-text');
  const progressWrap = document.getElementById('training-progress-wrap');
  const tpLog = document.getElementById('tp-log');
  const tpFill = document.getElementById('tp-fill');
  const tpPct = document.getElementById('tp-pct');
  const indicator = document.getElementById('mls-indicator');
  const badge = document.getElementById('mls-badge');

  btn.disabled = true;
  btnText.textContent = '⏳ Training in progress...';
  progressWrap.style.display = 'block';
  tpLog.innerHTML = '';
  indicator.className = 'mls-indicator training';
  badge.textContent = 'TRAINING';
  badge.className = 'mls-badge training';

  showToast('🧠 AI model training started!', '🧠');

  // Start training
  await fetch('/ml/train', { method: 'POST' });

  // Stream progress
  const evtSource = new EventSource('/ml/train/stream');
  evtSource.onmessage = (e) => {
    const data = JSON.parse(e.data);
    if (data.ping) return;

    if (data.pct !== undefined) {
      tpFill.style.width = data.pct + '%';
      tpPct.textContent = data.pct + '%';

      const line = document.createElement('div');
      line.className = 'tp-log-line' + (data.pct === 100 ? ' done' : '');
      line.textContent = data.msg;
      tpLog.appendChild(line);
      tpLog.scrollTop = tpLog.scrollHeight;
    }

    if (data.done) {
      evtSource.close();
      btn.disabled = false;
      btnText.textContent = '🧠 Retrain AI Models';
      showToast('✅ AI Models trained successfully!', '✅');
      loadMLStatus();
    }

    if (data.error) {
      evtSource.close();
      btn.disabled = false;
      btnText.textContent = '🧠 Train AI Models';
      showToast('❌ Training failed: ' + data.error, '❌');
      indicator.className = 'mls-indicator';
    }
  };
}

async function addSample() {
  const text = document.getElementById('sample-text').value.trim();
  const label = document.getElementById('sample-label').value;
  const type = document.getElementById('sample-type').value;

  if (!text) { showToast('Please enter sample text', '⚠️'); return; }

  const res = await fetch('/ml/dataset/add', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, label, type })
  });
  const data = await res.json();
  if (data.added) {
    document.getElementById('sample-text').value = '';
    showToast(`✅ Sample added! Dataset now has ${data.total} samples`, '✅');
    loadMLStatus();
  }
}

// Show ML predictions in results if available
const _origDisplay = displayResults;
displayResults = function(data) {
  _origDisplay(data);

  const mlSection = document.getElementById('ml-predictions-section');
  const mlGrid = document.getElementById('ml-pred-grid');

  if (data.ml_available && data.ml_predictions) {
    mlSection.style.display = 'block';
    mlGrid.innerHTML = '';

    const modelNames = { naive_bayes: 'Naive Bayes', random_forest: 'Random Forest', logistic_regression: 'Logistic Regression', ensemble: '🏆 Ensemble' };

    Object.entries(data.ml_predictions).forEach(([key, pred], i) => {
      const isPhish = pred.prediction === 'PHISHING';
      const card = document.createElement('div');
      card.className = 'ml-pred-card';
      card.style.animationDelay = (i * 0.1) + 's';
      card.innerHTML = `
        <div class="mpc-name">${modelNames[key] || key}</div>
        <div class="mpc-verdict ${isPhish ? 'phishing' : 'legit'}">${isPhish ? '⚠ PHISHING' : '✓ LEGITIMATE'}</div>
        <div class="mpc-prob">Phishing prob: <strong>${pred.phishing_prob}%</strong></div>
      `;
      mlGrid.appendChild(card);
    });

    const ensProb = data.ml_ensemble_prob || 0;
    setTimeout(() => {
      document.getElementById('meb-fill').style.width = ensProb + '%';
      document.getElementById('meb-pct').textContent = ensProb + '%';
    }, 500);
  } else {
    mlSection.style.display = 'none';
  }
};

// Load ML status on startup
loadMLStatus();
