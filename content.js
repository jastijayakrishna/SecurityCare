// Content script for AI Data Leak Detector
console.log('AI Data Leak Detector: Content script loaded');

// Inject detector and injected scripts into page world
(function inject() {
  try {
    console.log('AI Data Leak Detector: Starting injection...');
    
    // Guard DOM availability during injection for early document_start runs
    const root = document.head || document.documentElement;
    if (!root) return; // try again later if you ever run at start
    
    // Inject detector.js first
    const detectorScript = document.createElement('script');
    detectorScript.src = chrome.runtime.getURL('detector.js');
    detectorScript.onload = () => {
      console.log('AI Data Leak Detector: detector.js loaded');
      detectorScript.remove();
      
      // Then inject injected.js
      const injectedScript = document.createElement('script');
      injectedScript.src = chrome.runtime.getURL('injected.js');
      injectedScript.onload = () => {
        console.log('AI Data Leak Detector: injected.js loaded');
        injectedScript.remove();
      };
      injectedScript.onerror = (e) => console.error('AI Data Leak Detector: Failed to load injected.js', e);
      root.appendChild(injectedScript);
    };
    detectorScript.onerror = (e) => console.error('AI Data Leak Detector: Failed to load detector.js', e);
    root.appendChild(detectorScript);
    
  } catch (error) {
    console.error('AI Data Leak Detector: Injection failed', error);
  }
})();

// ISO date keys for safer sorting and deterministic behavior
function todayKey() {
  return new Date().toISOString().slice(0, 10); // YYYY-MM-DD
}

// Debounced stats writing to avoid storage races
let pendingStatsUpdate = null;
let pendingStats = null;

function scheduleStatsWrite(updateFn) {
  if (!pendingStats) pendingStats = {};
  updateFn(pendingStats);
  clearTimeout(pendingStatsUpdate);
  pendingStatsUpdate = setTimeout(() => {
    chrome.storage.local.get(['stats'], (res) => {
      const cur = res.stats || {};
      // merge pending into cur
      for (const day of Object.keys(pendingStats)) {
        cur[day] = cur[day] || { total:0, proceeded:0, types:{} };
        cur[day].total += pendingStats[day].total || 0;
        cur[day].proceeded += pendingStats[day].proceeded || 0;
        for (const [t, n] of Object.entries(pendingStats[day].types || {})) {
          cur[day].types[t] = (cur[day].types[t] || 0) + n;
        }
      }
      // prune last 30 days
      const keys = Object.keys(cur).sort().reverse().slice(0, 30);
      const pruned = {};
      for (const k of keys) pruned[k] = cur[k];
      chrome.storage.local.set({ stats: pruned });
      pendingStats = null;
    });
  }, 200); // batch within 200ms
}

// Bridge for page-extension communication
window.addEventListener('message', (event) => {
  // Only accept messages from this window (not iframes) and our marker
  if (event.source !== window) return;
  const data = event.data;
  if (!data || data.__ai_dlp !== true) return;

  // Optional: require same-origin
  if (event.origin && event.origin !== location.origin) return;
  
  try {
    if (data.type === 'telemetry') {
      const day = todayKey();
      const types = Array.isArray(data.types) ? data.types : [];
      scheduleStatsWrite((pend) => {
        pend[day] = pend[day] || { total:0, proceeded:0, types:{} };
        pend[day].total += 1;
        if (data.proceeded) pend[day].proceeded += 1;
        for (const t of types) {
          pend[day].types[t] = (pend[day].types[t] || 0) + 1;
        }
      });
    }
    
    if (data.type === 'rememberHost') {
      chrome.storage.local.get(['aiSkip'], (result) => {
        const skipMap = result.aiSkip || {};
        skipMap[data.host] = Date.now() + data.ttlMs;
        chrome.storage.local.set({ aiSkip: skipMap });
      });
    }
    
    if (data.type === 'shouldSkipHost') {
      chrome.storage.local.get(['aiSkip'], (result) => {
        const skipMap = result.aiSkip || {};
        const ok = !!(skipMap[data.host] && Date.now() < skipMap[data.host]);
        (event.source || window).postMessage({
          __ai_dlp: true,
          type: 'shouldSkipHostResult',
          id: data.id,
          ok
        }, '*');
      });
    }
    
  } catch (err) {
    console.error('AI Data Leak Detector: Bridge error', err);
  }
});