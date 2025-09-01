document.addEventListener('DOMContentLoaded', () => {
  chrome.storage.local.get(['stats'], (data) => {
    const stats = data?.stats || {};
    const today = new Date().toISOString().slice(0, 10); // YYYY-MM-DD
    const s = stats[today] || { total:0, proceeded:0, types:{} };
    const detCount = Object.values(s.types).reduce((a,b)=>a+b, 0);
    
    // Ensure element exists before updating
    const statsEl = document.getElementById('stats');
    if (statsEl) {
      statsEl.innerHTML = `
        <div class="stat">Total Intercepts: ${s.total}</div>
        <div class="stat">Detections Today: ${detCount}</div>
        <div class="stat">Proceeded After Warning: ${s.proceeded || 0}</div>
      `;
    }
  });

  // Ensure element exists before adding event listener
  const clearBtn = document.getElementById('clearStats');
  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      chrome.storage.local.set({ stats: {} }, () => location.reload());
    });
  }
});