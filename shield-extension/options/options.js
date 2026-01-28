document.addEventListener('DOMContentLoaded', () => {
  const autoScanEl = document.getElementById('auto-scan');
  const cacheResultsEl = document.getElementById('cache-results');
  const notifyDangerEl = document.getElementById('notify-danger');
  const notifySuspiciousEl = document.getElementById('notify-suspicious');
  const clearCacheBtn = document.getElementById('clear-cache');

  // Load saved settings
  chrome.storage.sync.get([
    'autoScan',
    'cacheResults',
    'notifyDanger',
    'notifySuspicious'
  ], (settings) => {
    autoScanEl.checked = settings.autoScan !== false;
    cacheResultsEl.checked = settings.cacheResults !== false;
    notifyDangerEl.checked = settings.notifyDanger !== false;
    notifySuspiciousEl.checked = settings.notifySuspicious !== false;
  });

  // Save settings on change
  autoScanEl.addEventListener('change', () => {
    chrome.storage.sync.set({ autoScan: autoScanEl.checked });
  });

  cacheResultsEl.addEventListener('change', () => {
    chrome.storage.sync.set({ cacheResults: cacheResultsEl.checked });
  });

  notifyDangerEl.addEventListener('change', () => {
    chrome.storage.sync.set({ notifyDanger: notifyDangerEl.checked });
  });

  notifySuspiciousEl.addEventListener('change', () => {
    chrome.storage.sync.set({ notifySuspicious: notifySuspiciousEl.checked });
  });

  // Clear cache
  clearCacheBtn.addEventListener('click', () => {
    if (confirm('Clear all cached scan results?')) {
      chrome.runtime.sendMessage({ type: 'CLEAR_CACHE' }, () => {
        alert('Cache cleared successfully');
      });
    }
  });
});