// Keep background minimal for MV3 service worker wakeups (optional).
chrome.runtime.onInstalled.addListener(() => {
  console.log('AI Data Leak Detector installed.');
});