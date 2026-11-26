// Profile: load the session from /api/me and send the CSRF header when signing out.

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
  document.getElementById('createdAt').textContent = new Date(data.user.createdAt).toLocaleString('en-US');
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
  show('Could not sign out. Refresh the page and try again.', 'error');
  button.disabled = false;
});

document.getElementById('logout-all').addEventListener('click', async event => {
  const button = event.currentTarget;
  button.disabled = true;
  const res = await fetch('/api/logout-all', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'x-csrf-token': csrfToken() },
  });
  if (res.ok) return location.replace('/login.html');
  show('Could not sign out everywhere. Refresh the page and try again.', 'error');
  button.disabled = false;
});

load().catch(() => show('Could not load your profile. Refresh the page and try again.', 'error'));
