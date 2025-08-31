// Inject detector then injected (page-world), and set up a bridge.

(function inject() {
  const add = (file) => new Promise((res) => {
    const s = document.createElement('script');
    s.src = chrome.runtime.getURL(file);
    s.onload = () => s.remove();
    (document.head || document.documentElement).appendChild(s);
    s.addEventListener('load', res);
  });

  // 1) detector, 2) injected
  add('detector.js').then(() => add('injected.js'));
})();

// Bridge page <-> extension
window.addEventListener('message', (ev) => {
  const d = ev.data;
  if (!d || d.__ai_dlp !== true) return;

  if (d.type === 'telemetry') {
    chrome.storage.local.get(['stats'], (data) => {
      const stats = data?.stats || {};
      const today = new Date().toDateString();
      stats[today] ||= { total: 0, proceeded: 0, types: {} };
      stats[today].total += 1;
      if (d.proceeded) stats[today].proceeded += 1;
      for (const t of new Set(d.types || [])) {
        stats[today].types[t] = (stats[today].types[t] || 0) + 1;
      }
      // keep last 30 days
      const keys = Object.keys(stats).sort((a,b)=> new Date(b)-new Date(a)).slice(0,30);
      const pruned = {}; for (const k of keys) pruned[k]=stats[k];
      chrome.storage.local.set({ stats: pruned });
    });
  }

  if (d.type === 'rememberHost') {
    chrome.storage.local.get(['aiSkip'], (store)=>{
      const map = store?.aiSkip || {};
      map[d.host] = Date.now() + d.ttlMs;
      chrome.storage.local.set({ aiSkip: map });
    });
  }

  if (d.type === 'shouldSkipHost') {
    chrome.storage.local.get(['aiSkip'], (store)=>{
      const map = store?.aiSkip || {};
      const ok = !!map[d.host] && Date.now() < map[d.host];
      window.postMessage({ __ai_dlp:true, type:'shouldSkipHostResult', id:d.id, ok }, '*');
    });
  }
});