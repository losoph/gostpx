let originalData = null;
let profilesMap = new Map();
let currentProfileName = '';
let clearPasswordFlag = false;
let passwordChanged = false;
let storedDnsDoh = '';

document.addEventListener('DOMContentLoaded', () => {
  loadSettings();

  document.getElementById('btn-check').addEventListener('click', checkConnection);
  document.getElementById('settings-form').addEventListener('submit', saveSettings);
  document.getElementById('btn-cancel').addEventListener('click', closeWindow);
  document.getElementById('btn-new-profile').addEventListener('click', showNewProfilePanel);
  document.getElementById('btn-cancel-new-profile').addEventListener('click', hideNewProfilePanel);
  document.getElementById('btn-confirm-new-profile').addEventListener('click', confirmCreateProfile);
  document.getElementById('new_profile_name').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      confirmCreateProfile();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      hideNewProfilePanel();
    }
  });

  document.getElementById('btn-delete-profile').addEventListener('click', showDeleteProfilePanel);
  document.getElementById('btn-cancel-delete').addEventListener('click', hideDeleteProfilePanel);
  document.getElementById('btn-confirm-delete').addEventListener('click', confirmDeleteProfile);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      const newPanel = document.getElementById('new-profile-panel');
      const delPanel = document.getElementById('delete-profile-panel');
      if (newPanel && !newPanel.classList.contains('hidden')) {
        hideNewProfilePanel();
      } else if (delPanel && !delPanel.classList.contains('hidden')) {
        hideDeleteProfilePanel();
      }
    }
  });

  document.getElementById('profile_select').addEventListener('change', (e) => {
    switchProfile(e.target.value);
  });

  document.getElementById('btn-clear-password').addEventListener('click', () => {
    clearPasswordFlag = true;
    passwordChanged = true;
    const pwdInput = document.getElementById('proxy_password');
    pwdInput.value = '';
    pwdInput.placeholder = '';
    document.getElementById('btn-clear-password').classList.add('hidden');
  });

  const pwdInput = document.getElementById('proxy_password');
  pwdInput.addEventListener('input', () => {
    passwordChanged = true;
    if (pwdInput.value !== '') {
      clearPasswordFlag = false;
      document.getElementById('btn-clear-password').classList.remove('hidden');
    } else {
      document.getElementById('btn-clear-password').classList.add('hidden');
    }
  });

  ['proxy_type', 'proxy_host', 'proxy_port', 'proxy_user', 'proxy_key_file'].forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener('input', syncCurrentProfileInMemory);
      el.addEventListener('change', syncCurrentProfileInMemory);
    }
  });
  document.getElementById('proxy_type').addEventListener('change', updateSSHKeyVisibility);
});

function updateSSHKeyVisibility() {
  const row = document.getElementById('ssh-key-row');
  if (!row) return;
  const isSSH = document.getElementById('proxy_type').value === 'ssh';
  row.classList.toggle('hidden', !isSSH);
}

function syncCurrentProfileInMemory() {
  if (!currentProfileName || !profilesMap.has(currentProfileName)) return;
  const p = profilesMap.get(currentProfileName);
  p.type = document.getElementById('proxy_type').value;
  p.host = document.getElementById('proxy_host').value.trim();
  p.port = parseInt(document.getElementById('proxy_port').value, 10) || 0;
  p.user = document.getElementById('proxy_user').value.trim();
  const keyEl = document.getElementById('proxy_key_file');
  p.key_file = keyEl ? keyEl.value.trim() : '';
}

function switchProfile(newName) {
  if (newName === currentProfileName) return;
  // Sync changes from old profile before switching
  syncCurrentProfileInMemory();
  selectProfile(newName);
}

function selectProfile(name) {
  currentProfileName = name;
  const selectEl = document.getElementById('profile_select');
  selectEl.value = name;

  const p = profilesMap.get(name) || {
    name,
    type: 'socks5',
    host: '',
    port: 1080,
    user: '',
    has_password: false
  };

  document.getElementById('proxy_type').value = p.type || 'socks5';
  document.getElementById('proxy_host').value = p.host || '';
  document.getElementById('proxy_port').value = p.port || '';
  document.getElementById('proxy_user').value = p.user || '';
  const keyEl = document.getElementById('proxy_key_file');
  if (keyEl) keyEl.value = p.key_file || '';
  updateSSHKeyVisibility();

  const pwdInput = document.getElementById('proxy_password');
  const clearBtn = document.getElementById('btn-clear-password');
  pwdInput.value = '';
  passwordChanged = false;
  clearPasswordFlag = false;

  if (p.has_password) {
    pwdInput.placeholder = '••••••••';
    clearBtn.classList.remove('hidden');
  } else {
    pwdInput.placeholder = 'пароль';
    clearBtn.classList.add('hidden');
  }

  const deleteBtn = document.getElementById('btn-delete-profile');
  if (deleteBtn) {
    deleteBtn.disabled = profilesMap.size <= 1;
  }
  hideNewProfilePanel();
  hideDeleteProfilePanel();
}

function showNewProfilePanel() {
  hideDeleteProfilePanel();
  const panel = document.getElementById('new-profile-panel');
  const input = document.getElementById('new_profile_name');
  const errEl = document.getElementById('new-profile-error');
  input.value = '';
  errEl.textContent = '';
  errEl.classList.add('hidden');
  panel.classList.remove('hidden');
  input.focus();
}

function hideNewProfilePanel() {
  const panel = document.getElementById('new-profile-panel');
  panel.classList.add('hidden');
  const errEl = document.getElementById('new-profile-error');
  errEl.textContent = '';
  errEl.classList.add('hidden');
}

function confirmCreateProfile() {
  const input = document.getElementById('new_profile_name');
  const errEl = document.getElementById('new-profile-error');
  const name = input.value.trim();

  if (!name) {
    errEl.textContent = 'Укажите имя профиля.';
    errEl.classList.remove('hidden');
    input.focus();
    return;
  }
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(name)) {
    errEl.textContent = 'Имя может содержать только латинские буквы, цифры, _, - (до 32 символов).';
    errEl.classList.remove('hidden');
    input.focus();
    return;
  }
  if (profilesMap.has(name)) {
    errEl.textContent = `Профиль "${name}" уже существует.`;
    errEl.classList.remove('hidden');
    input.focus();
    return;
  }

  // Save current profile edits in memory
  syncCurrentProfileInMemory();

  const newP = {
    name: name,
    type: 'socks5',
    host: '',
    port: 1080,
    user: '',
    has_password: false
  };
  profilesMap.set(name, newP);

  const selectEl = document.getElementById('profile_select');
  const opt = document.createElement('option');
  opt.value = name;
  opt.textContent = name;
  selectEl.appendChild(opt);

  hideNewProfilePanel();
  selectProfile(name);
  document.getElementById('proxy_host').focus();
}

function showDeleteProfilePanel() {
  hideNewProfilePanel();
  if (profilesMap.size <= 1) {
    showSaveStatus('Нельзя удалить единственный профиль.', true);
    return;
  }
  const panel = document.getElementById('delete-profile-panel');
  const target = document.getElementById('delete-profile-target');
  target.textContent = `"${currentProfileName}"`;
  panel.classList.remove('hidden');
}

function hideDeleteProfilePanel() {
  const panel = document.getElementById('delete-profile-panel');
  panel.classList.add('hidden');
}

async function confirmDeleteProfile() {
  if (profilesMap.size <= 1) {
    hideDeleteProfilePanel();
    showSaveStatus('Нельзя удалить единственный профиль.', true);
    return;
  }
  const toDelete = currentProfileName;
  hideDeleteProfilePanel();

  const deleteBtn = document.getElementById('btn-delete-profile');
  deleteBtn.disabled = true;
  showSaveStatus('Удаление профиля…', false);

  try {
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        delete_profile: toDelete
      })
    });
    const result = await res.json();
    if (!res.ok || !result.success) {
      throw new Error(result.error || `HTTP ${res.status}`);
    }
    showSaveStatus(`Профиль "${toDelete}" удалён`, false, true);
    await loadSettings();
  } catch (err) {
    console.error('Delete profile failed:', err);
    showSaveStatus(`Ошибка: ${err.message}`, true);
  } finally {
    deleteBtn.disabled = false;
  }
}

async function loadSettings() {
  passwordChanged = false;
  clearPasswordFlag = false;
  try {
    const res = await fetch('/api/settings');
    if (!res.ok) {
      throw new Error(`HTTP error ${res.status}`);
    }
    const data = await res.json();
    originalData = data;

    // Load profiles
    profilesMap.clear();
    const selectEl = document.getElementById('profile_select');
    selectEl.innerHTML = '';

    if (Array.isArray(data.profiles) && data.profiles.length > 0) {
      data.profiles.forEach(p => {
        profilesMap.set(p.name, { ...p });
        const opt = document.createElement('option');
        opt.value = p.name;
        opt.textContent = p.name;
        selectEl.appendChild(opt);
      });
    } else {
      const defName = data.active_profile || 'default';
      const defP = {
        name: defName,
        type: data.proxy_type || 'socks5',
        host: data.proxy_host || '',
        port: data.proxy_port || 1080,
        user: data.proxy_user || '',
        has_password: !!data.has_password
      };
      profilesMap.set(defName, defP);
      const opt = document.createElement('option');
      opt.value = defName;
      opt.textContent = defName;
      selectEl.appendChild(opt);
    }

    const activeName = (data.active_profile && profilesMap.has(data.active_profile))
      ? data.active_profile
      : profilesMap.keys().next().value;

    selectProfile(activeName);

    const modeEl = document.getElementById('mode');
    if (modeEl) {
      modeEl.value = data.mode || 'sysproxy';
    }
    storedDnsDoh = data.dns_doh || '';
    const dohEl = document.getElementById('dns_doh');
    if (dohEl) {
      dohEl.value = storedDnsDoh;
    }
    document.getElementById('autostart').checked = !!data.autostart;

    const credErrEl = document.getElementById('credentials-error');
    if (data.credentials_error) {
      credErrEl.textContent = `⚠ Ошибка чтения паролей: ${data.credentials_error}`;
      credErrEl.classList.remove('hidden');
    } else {
      credErrEl.classList.add('hidden');
    }

    if (!data.config_writable) {
      document.getElementById('readonly-banner').classList.remove('hidden');
      disableInputs(true);
    } else {
      document.getElementById('readonly-banner').classList.add('hidden');
      disableInputs(false);
    }
  } catch (err) {
    console.error('Failed to load settings:', err);
    showSaveStatus(`Ошибка загрузки: ${err.message}`, true);
  }
}

function disableInputs(disabled) {
  const form = document.getElementById('settings-form');
  const elements = form.querySelectorAll('input:not(#proxy_password), select');
  elements.forEach(el => el.disabled = disabled);
  document.getElementById('proxy_password').disabled = disabled;
  document.getElementById('btn-clear-password').disabled = disabled;
  document.getElementById('btn-save').disabled = disabled;
  document.getElementById('btn-new-profile').disabled = disabled;
  document.getElementById('btn-delete-profile').disabled = disabled;
  ['new_profile_name', 'btn-confirm-new-profile', 'btn-cancel-new-profile', 'btn-confirm-delete', 'btn-cancel-delete'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.disabled = disabled;
  });
}

async function checkConnection() {
  const statusEl = document.getElementById('check-status');
  statusEl.className = 'status-indicator testing';
  statusEl.textContent = 'Проверка…';

  const host = document.getElementById('proxy_host').value.trim();
  const port = parseInt(document.getElementById('proxy_port').value, 10);
  const type = document.getElementById('proxy_type').value;
  const user = document.getElementById('proxy_user').value.trim();
  const password = document.getElementById('proxy_password').value;
  const profile = currentProfileName;

  const keyEl = document.getElementById('proxy_key_file');
  const key_file = keyEl ? keyEl.value.trim() : '';

  if (!host || isNaN(port) || port <= 0) {
    statusEl.className = 'status-indicator error';
    statusEl.textContent = '✗ Укажите хост и порт';
    return;
  }

  try {
    const res = await fetch('/api/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        profile,
        type,
        host,
        port,
        user,
        key_file,
        password,
        password_changed: passwordChanged
      })
    });
    const result = await res.json();
    if (result.ok) {
      statusEl.className = 'status-indicator success';
      statusEl.textContent = `✓ Доступен (${result.rtt_ms} мс)`;
    } else {
      statusEl.className = 'status-indicator error';
      statusEl.textContent = `✗ ${result.error || 'Недоступен'}`;
    }
  } catch (err) {
    statusEl.className = 'status-indicator error';
    statusEl.textContent = `✗ Ошибка: ${err.message}`;
  }
}

async function saveSettings(e) {
  e.preventDefault();
  const saveBtn = document.getElementById('btn-save');
  saveBtn.disabled = true;
  showSaveStatus('Сохранение…', false);

  syncCurrentProfileInMemory();

  const profilesObj = {};
  for (const [name, p] of profilesMap.entries()) {
    profilesObj[name] = {
      type: p.type || 'socks5',
      host: p.host || '',
      port: p.port || 1080,
      user: p.user || '',
      key_file: p.key_file || ''
    };
  }

  const modeEl = document.getElementById('mode');
  const keyEl = document.getElementById('proxy_key_file');
  const payload = {
    active_profile: currentProfileName,
    profiles: profilesObj,
    mode: modeEl ? modeEl.value : 'sysproxy',
    proxy_type: document.getElementById('proxy_type').value,
    proxy_host: document.getElementById('proxy_host').value.trim(),
    proxy_port: parseInt(document.getElementById('proxy_port').value, 10) || 0,
    proxy_user: document.getElementById('proxy_user').value.trim(),
    proxy_key_file: keyEl ? keyEl.value.trim() : '',
    dns_doh: storedDnsDoh,
    autostart: document.getElementById('autostart').checked,
    password: document.getElementById('proxy_password').value,
    password_changed: passwordChanged,
    clear_password: clearPasswordFlag
  };

  try {
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const result = await res.json();
    if (!res.ok || !result.success) {
      throw new Error(result.error || `HTTP ${res.status}`);
    }
    showSaveStatus('Сохранено ✓', false, true);
    setTimeout(() => {
      loadSettings();
    }, 500);
  } catch (err) {
    console.error('Save failed:', err);
    showSaveStatus(`Ошибка: ${err.message}`, true);
  } finally {
    saveBtn.disabled = false;
  }
}

function showSaveStatus(msg, isError, isSuccess) {
  const el = document.getElementById('save-status');
  el.textContent = msg;
  if (isError) {
    el.className = 'save-status error';
  } else if (isSuccess) {
    el.className = 'save-status success';
    setTimeout(() => {
      if (el.textContent === msg) {
        el.textContent = '';
      }
    }, 3000);
  } else {
    el.className = 'save-status';
  }
}

function closeWindow() {
  if (window.wails && window.wails.Window && typeof window.wails.Window.Close === 'function') {
    window.wails.Window.Close();
  } else {
    window.close();
  }
}
