document.addEventListener('DOMContentLoaded', () => {
  chrome.storage.local.get(['stats'], (data) => {
    const stats = data?.stats || {};
    const today = new Date().toDateString();
    const s = stats[today] || { total:0, proceeded:0, types:{} };
    const detCount = Object.values(s.types).reduce((a,b)=>a+b, 0);
    document.getElementById('stats').innerHTML = `
      <div class="stat">Detections Today: ${detCount}</div>
      <div class="stat">Proceeded After Warning: ${s.proceeded || 0}</div>
    `;
  });

  document.getElementById('clearStats').addEventListener('click', () => {
    chrome.storage.local.set({ stats: {} }, () => location.reload());
  });
});