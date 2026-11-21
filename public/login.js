// 登录/注册页脚本：页签切换、CSRF 双提交令牌、强度提示、锁定倒计时。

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

// 与服务端一致：账号体系只用 ASCII 可见字符
const USERNAME_PATTERN = /^[A-Za-z0-9_.-]{3,20}$/;
const PASSWORD_PATTERN = /^[!-~]+$/;

let lockTimer = null;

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

/* ---------------- 页签 ---------------- */

function selectTab(name, { focusTab = false, updateHash = true } = {}) {
  const isRegister = name === 'register';
  loginPanel.hidden = isRegister;
  registerPanel.hidden = !isRegister;
  tabLogin.setAttribute('aria-selected', String(!isRegister));
  tabRegister.setAttribute('aria-selected', String(isRegister));
  tabLogin.tabIndex = isRegister ? -1 : 0;
  tabRegister.tabIndex = isRegister ? 0 : -1;
  cardTitle.textContent = isRegister ? '创建账号' : '登录';
  cardLede.textContent = isRegister ? '创建账号，只需几秒' : '欢迎回来，使用你的账号继续';
  document.title = `${cardTitle.textContent} · 认证演示`;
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

// 左右方向键切换（WAI-ARIA tabs 模式），焦点留在页签上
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

/* ---------------- 强度提示 ---------------- */

function describeStrength(password) {
  if (!password) return null;
  if (!PASSWORD_PATTERN.test(password)) return { level: 'weak', text: '只能用英文和符号' };
  if (password.length < 8) return { level: 'weak', text: `还差 ${8 - password.length} 位` };
  if (/^\d+$/.test(password)) return { level: 'weak', text: '不能是纯数字' };
  if (new Set(password).size === 1) return { level: 'weak', text: '不能全是同一字符' };
  if (weakPasswords.has(password.toLowerCase())) return { level: 'weak', text: '过于常见' };
  return password.length >= 12 ? { level: 'strong', text: '够强' } : { level: 'medium', text: '可用' };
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

/* ---------------- 锁定倒计时 ---------------- */

function formatWait(seconds) {
  if (seconds < 60) return `${seconds} 秒`;
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

// 文案里用“分/秒”，比 14:58 更好读
function describeWait(seconds) {
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest ? `${minutes} 分 ${rest} 秒` : `${minutes} 分钟`;
}

function startLockCountdown(seconds) {
  if (lockTimer) clearInterval(lockTimer);
  let remaining = Math.max(0, Math.ceil(seconds));
  const submit = loginForm.querySelector('button[type=submit]');
  const paint = () => {
    if (remaining <= 0) {
      clearInterval(lockTimer);
      lockTimer = null;
      submit.disabled = false;
      submit.textContent = '登录';
      show('login', '可以重新尝试了', 'success');
      return;
    }
    submit.disabled = true;
    submit.textContent = `请等待 ${formatWait(remaining)}`;
    show('login', `尝试次数过多，请 ${describeWait(remaining)}后再试`, 'error');
    remaining -= 1;
  };
  paint();
  lockTimer = setInterval(paint, 1000);
}

/* ---------------- 交互 ---------------- */

document.querySelectorAll('.toggle').forEach(button => {
  button.addEventListener('click', () => {
    const form = document.getElementById(button.dataset.target);
    const input = form.querySelector('input[name=password]');
    const visible = input.type === 'text';
    input.type = visible ? 'password' : 'text';
    button.textContent = visible ? '显示' : '隐藏';
    button.setAttribute('aria-label', visible ? '显示密码' : '隐藏密码');
    button.setAttribute('aria-pressed', String(!visible));
    input.focus();
  });
});

registerForm.querySelector('input[name=password]').addEventListener('input', event => {
  renderStrength(event.target.value);
});

loginForm.addEventListener('submit', async event => {
  event.preventDefault();
  const { username, password } = Object.fromEntries(new FormData(loginForm));
  lock(loginForm, true);
  show('login', '登录中…');
  try {
    const { ok, status, data } = await post('/api/login', { username, password });
    if (status === 429 && data.retryAfter) {
      lock(loginForm, false);
      startLockCountdown(data.retryAfter);
      return;
    }
    if (!ok) return show('login', data.message || '登录失败', 'error');
    show('login', '登录成功，正在跳转…', 'success');
    location.href = '/home.html';
  } catch {
    show('login', '网络异常，请稍后再试', 'error');
  } finally {
    if (!lockTimer) lock(loginForm, false);
  }
});

registerForm.addEventListener('submit', async event => {
  event.preventDefault();
  const { username, password, confirm } = Object.fromEntries(new FormData(registerForm));
  // 本地先挡一遍明显不合规的输入，省一次往返；服务端仍会再校验
  if (!USERNAME_PATTERN.test(username.trim())) {
    show('register', '用户名需 3~20 位，只能用字母、数字、下划线、点或短横线', 'error');
    registerForm.querySelector('input[name=username]').focus();
    return;
  }
  if (!PASSWORD_PATTERN.test(password)) {
    show('register', '密码只能包含字母、数字和常用符号（不支持空格和中文）', 'error');
    registerForm.querySelector('input[name=password]').focus();
    return;
  }
  if (password.length < 8) {
    show('register', '密码至少 8 位', 'error');
    registerForm.querySelector('input[name=password]').focus();
    return;
  }
  if (password !== confirm) {
    show('register', '两次输入的密码不一致', 'error');
    registerForm.querySelector('input[name=confirm]').focus();
    return;
  }
  lock(registerForm, true);
  show('register', '注册中…');
  try {
    const { ok, data } = await post('/api/register', { username, password });
    if (!ok) return show('register', data.message || '注册失败', 'error');
    show('register', '注册成功，请用刚才的账号登录', 'success');
    registerForm.reset();
    renderStrength('');
    loginForm.querySelector('input[name=username]').value = username;
    selectTab('login', { updateHash: true });
    // 注册面板已隐藏，成功提示要在登录面板再给一次，否则用户看不到反馈
    show('login', '注册成功，请输入密码登录', 'success');
    loginForm.querySelector('input[name=password]').focus();
  } catch {
    show('register', '网络异常，请稍后再试', 'error');
  } finally {
    lock(registerForm, false);
  }
});

/* ---------------- 初始化 ---------------- */

initTab();

ensureCsrf()
  .then(async () => {
    const res = await fetch('/api/me', { credentials: 'same-origin' });
    const data = await res.json().catch(() => ({}));
    if (data.lockRemainingMs > 0) startLockCountdown(data.lockRemainingMs / 1000);
  })
  .catch(() => {});
