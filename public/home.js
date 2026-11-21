// 个人中心：从 /api/me 加载会话信息；退出登录需带 CSRF header。

function csrfToken() {
  return document.cookie
    .split('; ')
    .find(part => part.startsWith('csrf='))
    ?.slice(5) ?? '';
}

const messageEl = document.getElementById('message');

function show(text, type = '') {
  messageEl.textContent = text;
  messageEl.className = `message ${type}`.trim();
}

async function load() {
  const res = await fetch('/api/me', { credentials: 'same-origin' });
  const data = await res.json();
  if (!data.user) {
    location.replace('/login.html');
    return;
  }
  document.getElementById('username').textContent = data.user.username;
  document.getElementById('userId').textContent = data.user.id;
  document.getElementById('createdAt').textContent = new Date(data.user.createdAt).toLocaleString('zh-CN');
}

document.getElementById('logout').addEventListener('click', async event => {
  const button = event.currentTarget;
  button.disabled = true;
  const res = await fetch('/api/logout', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'x-csrf-token': csrfToken() },
  });
  if (res.ok) return location.replace('/login.html');
  show('退出失败，请刷新后重试', 'error');
  button.disabled = false;
});

load().catch(() => show('加载失败，请刷新重试', 'error'));
