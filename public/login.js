// Auth page: tabs, double-submit CSRF tokens, password strength, and lockout timers.

const loginMsg = document.getElementById('message');
const registerMsg = document.getElementById('register-message');
const loginForm = document.getElementById('login-form');
const registerForm = document.getElementById('register-form');
const loginPanel = document.getElementById('panel-login');
const registerPanel = document.getElementById('panel-register');
const tabLogin = document.getElementById('tab-login');
const tabRegister = document.getElementById('tab-register');
const cardTitle = document.getElementById('card-title');
const cardLede = document.getElementById('card-lede');
const strengthEl = document.getElementById('strength');
const strengthBar = strengthEl.querySelector('.strength-bar');
const strengthText = strengthEl.querySelector('.strength-text');

const weakPasswords = new Set([
  'password', 'password1', 'password123', '12345678', '123456789', '1234567890',
  'qwertyui', 'qwerty123', 'abc12345', 'abcd1234', 'admin123', 'iloveyou',
  'a1234567', 'qq123456', 'aa123456', '1qaz2wsx', 'zxcvbnm1', 'passw0rd',
]);

// Match the server's ASCII-only rules.
const USERNAME_PATTERN = /^[A-Za-z0-9_.-]{3,20}$/;
const PASSWORD_PATTERN = /^[!-~]+$/;

const loginUsername = loginForm.querySelector('input[name=username]');
const loginSubmit = loginForm.querySelector('button[type=submit]');
const lockStorageKey = 'auth-demo:login-lock';
let lockTimer = null;
let loginWait = null;
let showingWait = false;
let loginPending = false;

function show(target, text, type = '') {
  const el = target === 'register' ? registerMsg : loginMsg;
  el.textContent = text;
  el.className = `message ${type}`.trim();
}

function csrfToken() {
  return document.cookie
    .split('; ')
    .find(part => part.startsWith('csrf='))
    ?.slice(5) ?? '';
}

async function ensureCsrf() {
  if (csrfToken()) return;
  await fetch('/api/me', { credentials: 'same-origin' });
}

async function post(path, payload) {
  await ensureCsrf();
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', 'x-csrf-token': csrfToken() },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

function lock(form, locked) {
  for (const element of form.elements) element.disabled = locked;
}

/* ---------------- Tabs ---------------- */

function selectTab(name, { focusTab = false, updateHash = true } = {}) {
  const isRegister = name === 'register';
  loginPanel.hidden = isRegister;
  registerPanel.hidden = !isRegister;
  tabLogin.setAttribute('aria-selected', String(!isRegister));
  tabRegister.setAttribute('aria-selected', String(isRegister));
  tabLogin.tabIndex = isRegister ? -1 : 0;
  tabRegister.tabIndex = isRegister ? 0 : -1;
  cardTitle.textContent = isRegister ? 'Create an account' : 'Sign in';
  cardLede.textContent = isRegister ? 'It only takes a few seconds.' : 'Welcome back. Sign in to continue.';
  document.title = `${cardTitle.textContent} | Auth Demo`;
  if (updateHash) history.replaceState(null, '', isRegister ? '#register' : '#login');
  if (focusTab) (isRegister ? tabRegister : tabLogin).focus();
}

function focusFirstField(name) {
  const form = name === 'register' ? registerForm : loginForm;
  form.querySelector('input[name=username]').focus();
}

function initTab() {
  if (location.hash === '#register') {
    selectTab('register', { updateHash: false });
    focusFirstField('register');
    return;
  }
  selectTab('login', { updateHash: false });
}

tabLogin.addEventListener('click', () => selectTab('login'));
tabRegister.addEventListener('click', () => selectTab('register'));

document.querySelectorAll('[data-tab]').forEach(button => {
  button.addEventListener('click', () => {
    selectTab(button.dataset.tab);
    focusFirstField(button.dataset.tab);
  });
});

// Keep focus on the tabs when switching with the arrow keys (WAI-ARIA tabs pattern).
for (const [tab, otherName] of [[tabLogin, 'register'], [tabRegister, 'login']]) {
  tab.addEventListener('keydown', event => {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
    event.preventDefault();
    selectTab(otherName, { focusTab: true });
  });
}

window.addEventListener('hashchange', () => {
  selectTab(location.hash === '#register' ? 'register' : 'login', { updateHash: false });
});

/* ---------------- Password strength ---------------- */

function describeStrength(password) {
  if (!password) return null;
  if (!PASSWORD_PATTERN.test(password)) return { level: 'weak', text: 'Use only ASCII letters, numbers, and symbols.' };
  if (password.length < 8) return { level: 'weak', text: `Add ${8 - password.length} more.` };
  if (/^\d+$/.test(password)) return { level: 'weak', text: 'Cannot contain only digits.' };
  if (new Set(password).size === 1) return { level: 'weak', text: 'Cannot repeat a single character.' };
  if (weakPasswords.has(password.toLowerCase())) return { level: 'weak', text: 'Too common.' };
  return password.length >= 12 ? { level: 'strong', text: 'Strong' } : { level: 'medium', text: 'Fair' };
}

function renderStrength(password) {
  const info = describeStrength(password);
  if (!info) {
    strengthEl.hidden = true;
    strengthEl.dataset.level = '';
    return;
  }
  strengthEl.hidden = false;
  strengthEl.dataset.level = info.level;
  strengthBar.style.width = info.level === 'strong' ? '100%' : info.level === 'medium' ? '62%' : '30%';
  strengthText.textContent = info.text;
}

/* ---------------- Lockout countdown ---------------- */

function formatWait(seconds) {
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

// Use readable units in the message and a compact timer on the button.
function describeWait(seconds) {
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest ? `${minutes}m ${rest}s` : `${minutes}m`;
}

function saveLoginWait(wait) {
  try {
    if (wait) sessionStorage.setItem(lockStorageKey, JSON.stringify(wait));
    else sessionStorage.removeItem(lockStorageKey);
  } catch { /* Keep the countdown in memory if storage is unavailable. */ }
}

function paintLoginWait() {
  const remaining = loginWait ? Math.ceil((loginWait.until - Date.now()) / 1000) : 0;
  if (remaining <= 0 && loginWait) {
    clearInterval(lockTimer);
    lockTimer = null;
    loginWait = null;
    saveLoginWait(null);
  }
  if (loginPending) return;
  const active = Boolean(loginWait && (loginWait.scope === 'ip' || loginWait.account === loginUsername.value.trim()));
  loginSubmit.disabled = active;
  loginSubmit.textContent = active ? `Wait ${formatWait(remaining)}` : 'Sign in';
  if (active) {
    const subject = loginWait.scope === 'ip' ? 'Too many sign-in requests from this network' : 'Too many attempts for this account';
    show('login', `${subject}. Try again in ${describeWait(remaining)}.`, 'error');
  } else if (showingWait) {
    show('login', remaining > 0 ? '' : 'You can try again now.', remaining > 0 ? '' : 'success');
  }
  showingWait = active;
}

function startLockCountdown(wait) {
  clearInterval(lockTimer);
  loginWait = wait;
  lockTimer = setInterval(paintLoginWait, 1000);
  paintLoginWait();
}

loginUsername.addEventListener('input', paintLoginWait);

/* ---------------- Form interactions ---------------- */

document.querySelectorAll('.toggle').forEach(button => {
  button.addEventListener('click', () => {
    const form = document.getElementById(button.dataset.target);
    const input = form.querySelector('input[name=password]');
    const visible = input.type === 'text';
    input.type = visible ? 'password' : 'text';
    button.textContent = visible ? 'Show' : 'Hide';
    button.setAttribute('aria-label', visible ? 'Show password' : 'Hide password');
    button.setAttribute('aria-pressed', String(!visible));
    input.focus();
  });
});

registerForm.querySelector('input[name=password]').addEventListener('input', event => {
  renderStrength(event.target.value);
});

loginForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (loginPending || loginSubmit.disabled) return;
  const { username, password } = Object.fromEntries(new FormData(loginForm));
  loginPending = true;
  lock(loginForm, true);
  show('login', 'Signing in…');
  try {
    const { ok, status, data } = await post('/api/login', { username, password });
    if (status === 429 && data.retryAfter > 0) {
      const wait = { scope: data.scope, account: username.trim(), until: Date.now() + data.retryAfter * 1000 };
      saveLoginWait(wait);
      startLockCountdown(wait);
      return;
    }
    if (!ok) return show('login', data.message || 'Could not sign in.', 'error');
    show('login', 'Signed in. Redirecting…', 'success');
    location.href = '/home.html';
  } catch {
    show('login', 'Network error. Try again later.', 'error');
  } finally {
    loginPending = false;
    lock(loginForm, false);
    paintLoginWait();
  }
});

registerForm.addEventListener('submit', async event => {
  event.preventDefault();
  const { username, password, confirm } = Object.fromEntries(new FormData(registerForm));
  // Reject invalid input before sending it; the server still validates it.
  if (!USERNAME_PATTERN.test(username.trim())) {
    show('register', 'Username must be 3–20 characters: letters, numbers, underscores, periods, or hyphens.', 'error');
    registerForm.querySelector('input[name=username]').focus();
    return;
  }
  if (!PASSWORD_PATTERN.test(password)) {
    show('register', 'Use only ASCII letters, numbers, and symbols. Spaces are not allowed.', 'error');
    registerForm.querySelector('input[name=password]').focus();
    return;
  }
  if (password.length < 8) {
    show('register', 'Password must be at least 8 characters.', 'error');
    registerForm.querySelector('input[name=password]').focus();
    return;
  }
  if (password !== confirm) {
    show('register', 'Passwords do not match.', 'error');
    registerForm.querySelector('input[name=confirm]').focus();
    return;
  }
  lock(registerForm, true);
  show('register', 'Creating account…');
  try {
    const { ok, data } = await post('/api/register', { username, password });
    if (!ok) return show('register', data.message || 'Could not create your account.', 'error');
    show('register', 'Account created. Sign in with your new account.', 'success');
    registerForm.reset();
    renderStrength('');
    loginUsername.value = username.trim();
    selectTab('login', { updateHash: true });
    paintLoginWait();
    // Show confirmation in the sign-in panel after hiding the registration panel.
    if (!showingWait) show('login', 'Account created. Enter your password to sign in.', 'success');
    loginForm.querySelector('input[name=password]').focus();
  } catch {
    show('register', 'Network error. Try again later.', 'error');
  } finally {
    lock(registerForm, false);
  }
});

/* ---------------- Initialization ---------------- */

initTab();

try {
  const wait = JSON.parse(sessionStorage.getItem(lockStorageKey));
  if (wait?.until > Date.now()) {
    if (wait.scope === 'account' && !loginUsername.value) loginUsername.value = wait.account;
    startLockCountdown(wait);
  } else {
    saveLoginWait(null);
  }
} catch { /* If storage is unavailable, use the server's next sign-in response. */ }

ensureCsrf().catch(() => {});
