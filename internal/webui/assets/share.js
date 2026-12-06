const $ = (id) => document.getElementById(id);

const token = window.location.pathname.replace(/^\/s\//, '').split('/')[0];

function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  const units = ['KiB', 'MiB', 'GiB'];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  return v.toFixed(1) + ' ' + units[u];
}

let previewData = null;

async function init() {
  if (!token) {
    $('file-title').textContent = 'Invalid share link';
    return;
  }
  const resp = await fetch('/api/v1/s/' + encodeURIComponent(token));
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    $('file-title').textContent = 'Share link unavailable';
    $('share-error').textContent = err.error || 'This link may have expired or been revoked.';
    $('share-error').classList.remove('hidden');
    return;
  }
  previewData = await resp.json();
  $('file-title').textContent = previewData.file_name;
  $('file-meta').textContent = `${fmtBytes(previewData.size)} · Encryption: ${previewData.encryption_mode}`;
  $('file-hashes').textContent = `SHA-384: ${previewData.sha384 || 'n/a'}\nSHA-256: ${previewData.sha256 || 'n/a'}`;

  if (previewData.requires_link_password) {
    $('secrets-row').classList.remove('hidden');
    $('link-password').classList.remove('hidden');
  }
  if (previewData.requires_file_passphrase) {
    $('secrets-row').classList.remove('hidden');
    $('file-passphrase').classList.remove('hidden');
  }

  $('download-btn').disabled = false;
  $('manifest-link').href = '/api/v1/s/' + encodeURIComponent(token) + '/manifest';
  $('manifest-link').classList.remove('hidden');
  $('share-qr-img').src = '/api/v1/s/' + encodeURIComponent(token) + '/qr';
  $('qr-container').classList.remove('hidden');
}

$('download-btn').addEventListener('click', async () => {
  $('share-error').classList.add('hidden');
  const body = {
    password: $('link-password').value,
    passphrase: $('file-passphrase').value,
  };
  const resp = await fetch('/api/v1/s/' + encodeURIComponent(token) + '/download', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    $('share-error').textContent = err.error || 'Download failed';
    $('share-error').classList.remove('hidden');
    return;
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = previewData ? previewData.file_name : 'download';
  a.click();
  URL.revokeObjectURL(url);
});

init();
