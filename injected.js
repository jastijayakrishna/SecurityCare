// Page-world script. Relies on global SensitiveDataDetector (from detector.js).
(function(){
  if (window.__aiDlpLoaded) return; // Prevent double injection
  window.__aiDlpLoaded = true;
  
  const detector = new SensitiveDataDetector();

  // Load AI domains (optional: keep a local fallback)
  const AI_HOSTS = new Set([
    'openai.com','chatgpt.com','anthropic.com','claude.ai','gemini.google.com','perplexity.ai','you.com',
    'bing.com','poe.com','writesonic.com','jasper.ai','copy.ai','notion.so','coda.io','airtable.com',
    'x.ai','grok.ai'
  ]);
  
  // Safe domain matching with proper URL parsing
  function parseHost(url) {
    try {
      if (typeof url !== 'string') return null;
      if (url.startsWith('//')) url = location.protocol + url;
      if (!url.includes('://')) url = location.protocol + '//' + url;
      return new URL(url).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  
  function hostMatches(url) {
    const host = parseHost(url);
    if (!host) return false;
    return [...AI_HOSTS].some(domain => host === domain || host.endsWith('.' + domain));
  }

  // Debouncing and rate limiting
  const activeModals = new Set();
  const recentDecisions = new Map(); // host -> {decision, timestamp}
  const DECISION_CACHE_MS = 30 * 1000; // 30 seconds
  let globalModalActive = false;

  // Bridge helpers - Fix postMessage recursion
  let bridgeReady = false;
  let pendingBridgeRequests = [];
  const originalPostMessage = window.postMessage.bind(window);
  
  const askSkip = (host) => new Promise((resolve)=>{
    const request = { 
      type:'shouldSkipHost', 
      host, 
      id: Math.random().toString(36).slice(2), 
      done:false, 
      resolve:(v)=>{ if(!request.done){ request.done=true; resolve(!!v); } } 
    };
    
    if (!bridgeReady) {
      pendingBridgeRequests.push(request);
      setTimeout(() => request.resolve(false), 1000);
      return;
    }
    
    const onMsg = (ev)=>{
      const d = ev.data;
      if (d && d.__ai_dlp && d.type==='shouldSkipHostResult' && d.id===request.id) {
        window.removeEventListener('message', onMsg);
        request.resolve(d.ok);
      }
    };
    window.addEventListener('message', onMsg);
    originalPostMessage({ __ai_dlp:true, type:'shouldSkipHost', host, id: request.id }, '*');
    setTimeout(()=>{ window.removeEventListener('message', onMsg); request.resolve(false); }, 2000);
  });
  
  const rememberHost = (host, ttlMs) => originalPostMessage({ __ai_dlp:true, type:'rememberHost', host, ttlMs }, '*');
  const logTelemetry = (types, proceeded) => originalPostMessage({ __ai_dlp:true, type:'telemetry', types, proceeded }, '*');

  // Simple hash function for content
  function simpleHash(str) {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash; // Convert to 32-bit integer
    }
    return Math.abs(hash).toString(36);
  }

  // Check recent decision cache
  function checkRecentDecision(host, findingTypes, content) {
    const contentHash = simpleHash(content.slice(0, 500)); // Hash first 500 chars
    const key = host + ':' + findingTypes.sort().join(',') + ':' + contentHash;
    const recent = recentDecisions.get(key);
    if (recent && Date.now() - recent.timestamp < DECISION_CACHE_MS) {
      return recent.decision;
    }
    return null;
  }
  
  function cacheDecision(host, findingTypes, decision, content) {
    const contentHash = simpleHash(content.slice(0, 500)); // Hash first 500 chars
    const key = host + ':' + findingTypes.sort().join(',') + ':' + contentHash;
    recentDecisions.set(key, { decision, timestamp: Date.now() });
    
    // Cleanup old entries
    if (recentDecisions.size > 50) {
      const oldest = Math.min(...[...recentDecisions.values()].map(v => v.timestamp));
      for (const [k, v] of recentDecisions) {
        if (v.timestamp === oldest) {
          recentDecisions.delete(k);
          break;
        }
      }
    }
  }

  // Modal (escape/backdrop + remember + debouncing)
  async function confirmModal(dest, findings, score, content){
    const host = parseHost(dest) || dest;
    const findingTypes = [...new Set(findings.map(f=>f.type))];
    
    // Check recent decision cache first
    const recentDecision = checkRecentDecision(host, findingTypes, content);
    if (recentDecision !== null) {
      return recentDecision;
    }
    
    // Prevent multiple modals globally
    if (globalModalActive) {
      return false; // Default to block if modal already active
    }
    
    // Check if modal already active for this host
    const modalKey = host;
    if (activeModals.has(modalKey)) {
      return false; // Default to block if modal spam
    }
    
    activeModals.add(modalKey);
    globalModalActive = true;
    
    try {
      // Check skip list
      if (await askSkip(host)) {
        return true;
      }

      let secs = score>=60?5:2;
      const wrap = document.createElement('div');
      wrap.style.cssText='position:fixed;top:20px;right:20px;z-index:2147483647;max-width:400px;box-shadow:0 10px 25px rgba(0,0,0,0.3)';
      const box = document.createElement('div');
      box.style.cssText='background:#0f172a;color:#e2e8f0;border:1px solid #334155;border-radius:12px;padding:16px;font:14px system-ui';
      const kinds = findingTypes;
      box.innerHTML = `
        <h3 style="margin:0 0 8px;font-size:16px">${score>=60?'High-risk data detected':'Check before sending'}</h3>
        <p style="margin:0 0 8px 0">Destination: <code>${host}</code></p>
        <p style="margin:0 0 8px 0">Detected: <strong>${kinds.join(', ')}</strong></p>
        <label style="display:flex;gap:8px;align-items:center;margin:8px 0">
          <input id="ai-remember" type="checkbox" /> Don't warn on this site for 5 minutes
        </label>
        <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:12px;flex-wrap:wrap">
          <button id="ai-cancel" style="padding:10px 12px;background:#1f2937;color:#e5e7eb;border:1px solid #374151;border-radius:8px;cursor:pointer">Go back</button>
          <button id="ai-send" disabled style="padding:10px 12px;background:#7c3aed;color:#fff;border:none;border-radius:8px;cursor:pointer;opacity:0.5">Send anyway (${secs})</button>
        </div>`;
      wrap.appendChild(box); document.body.appendChild(wrap);

      const sendBtn = box.querySelector('#ai-send'); 
      const cancelBtn = box.querySelector('#ai-cancel'); 
      const remember = box.querySelector('#ai-remember');
      
      const timer = setInterval(()=>{ 
        secs--; 
        sendBtn.textContent=`Send anyway (${secs})`;
        if(secs<=0){ 
          sendBtn.disabled=false; 
          sendBtn.style.opacity='1';
          sendBtn.textContent='Send anyway'; 
          clearInterval(timer);
        } 
      },1000);
      
      const cleanup = (decision)=>{ 
        clearInterval(timer); 
        wrap.remove(); 
        activeModals.delete(modalKey);
        globalModalActive = false;
        cacheDecision(host, findingTypes, decision, content);
        if (decision && remember.checked) {
          rememberHost(host, 5*60*1000);
        }
      };

      return await new Promise((resolve)=>{
        cancelBtn.onclick=()=>{ cleanup(false); resolve(false); };
        sendBtn.onclick =()=>{ if(!sendBtn.disabled) { cleanup(true); resolve(true); } };
        
        // Escape & backdrop
        const onKey = (ev)=>{ 
          if(ev.key==='Escape'){ 
            ev.preventDefault(); 
            cleanup(false); 
            resolve(false);
          } 
        };
        document.addEventListener('keydown', onKey, { once:true });
        // No backdrop click handler needed for positioned popup
      });
      
    } finally {
      activeModals.delete(modalKey);
      globalModalActive = false;
    }
  }

  // Risk scoring (align with detector severities)
  function riskScore(findings){
    const W = { PRIVATE_KEY:100, OPENAI_KEY:80, ANTHROPIC_KEY:80, GITHUB_TOKEN:70, STRIPE_KEY:80,
                DB_URL:70, CREDIT_CARD:70, JWT:60, SSN:60, HIGH_ENTROPY:40, EMAIL:10, PHONE:10,
                API_KEY:70 }; // Added generic API_KEY weight
    let s = 0; 
    for (const f of findings) {
      s += (W[f.type] || (f.severity==='CRITICAL'?60: f.severity==='HIGH'?40:10));
    }
    return Math.min(100, s);
  }

  async function decideWarnOnly(payload, dest){
    const res = detector.detect(payload);
    const findings = res.findings.filter(f => f.severity !== 'LOW');
    const score = riskScore(findings);
    if (score < 20) { 
      logTelemetry(findings.map(f=>f.type), true); 
      return true; 
    }
    const ok = await confirmModal(dest, findings, score, payload);
    logTelemetry(findings.map(f=>f.type), ok);
    return ok;
  }

  // Initialize bridge communication - whitelist internal events
  window.addEventListener('message', (ev) => {
    if (ev.data && ev.data.__ai_dlp) {
      if (ev.data.type === 'bridgeReady') {
        bridgeReady = true;
        for (const req of pendingBridgeRequests) {
          originalPostMessage({ __ai_dlp:true, type:'shouldSkipHost', host:req.host, id:req.id }, '*');
          // Each req has its own timeout already; responses will hit the same handler
        }
        pendingBridgeRequests = [];
      }
      // Don't process internal messages as potential sensitive data
      return;
    }
  });
  
  // Signal bridge ready after short delay
  setTimeout(() => {
    bridgeReady = true;
    originalPostMessage({ __ai_dlp: true, type: 'bridgeReady' }, '*');
  }, 100);

  // Hook sinks with GET scanning and proper body handling
  const _fetch = window.fetch;
  window.fetch = async function(input, init={}){
    let url, method = (init?.method || 'GET').toUpperCase();
    
    if (typeof input === 'string') {
      url = input;
    } else if (input instanceof Request) {
      url = input.url;
      method = input.method;
    } else {
      url = input?.url;
    }
    
    if (url && hostMatches(url)) {
      // Check GET query parameters
      if (method === 'GET') {
        try {
          const urlObj = new URL(url);
          const queryString = urlObj.search;
          if (queryString && queryString.length > 1) {
            const ok = await decideWarnOnly(decodeURIComponent(queryString.slice(1)), url);
            if (!ok) return new Response('Cancelled by user', { status: 499 });
          }
        } catch (e) {
          // Ignore URL parsing errors
        }
      }
      
      // Check POST/PUT body
      let body = init?.body;
      if (input instanceof Request && !body) {
        try {
          const cloned = input.clone();
          body = await cloned.text();
        } catch (e) {
          // Body already consumed or not readable
        }
      }
      
      if (body) {
        let text = '';
        if (typeof body === 'string') {
          text = body;
        } else if (body instanceof URLSearchParams) {
          text = body.toString();
        } else if (body instanceof FormData) {
          text = [...body.entries()].map(([k,v])=>`${k}=${v instanceof File ? v.name : v}`).join('&');
        } else if (body instanceof Blob) {
          text = await body.text();
        } else if (body instanceof ArrayBuffer) {
          text = new TextDecoder().decode(body);
        }
        
        if (text) {
          const ok = await decideWarnOnly(text, url);
          if (!ok) return new Response('Cancelled by user', { status: 499 });
        }
      }
    }
    return _fetch.apply(this, arguments);
  };

  // XMLHttpRequest with absolute URL resolution and GET scanning
  const _xhrOpen = XMLHttpRequest.prototype.open;
  const _xhrSend = XMLHttpRequest.prototype.send;
  
  XMLHttpRequest.prototype.open = function(method, url, ...args){
    // Resolve relative URLs
    try {
      this.__ai_url = new URL(url, location.href).href;
      this.__ai_method = (method || 'GET').toUpperCase();
    } catch (e) {
      this.__ai_url = url;
      this.__ai_method = (method || 'GET').toUpperCase();
    }
    return _xhrOpen.call(this, method, url, ...args);
  };
  
  XMLHttpRequest.prototype.send = function(body){
    const url = this.__ai_url, method = this.__ai_method || 'GET';
    const proceed = () => _xhrSend.call(this, body);

    if (url && hostMatches(url)) {
      if (method === 'GET') {
        try {
          const q = new URL(url).search;
          if (q && q.length > 1) return decideWarnOnly(decodeURIComponent(q.slice(1)), url).then(ok => ok && proceed());
        } catch {}
      }

      const scanBody = async () => {
        if (!body) return true;
        if (typeof body === 'string') return decideWarnOnly(body, url);
        if (body instanceof URLSearchParams) return decideWarnOnly(body.toString(), url);
        if (body instanceof FormData) return decideWarnOnly([...body.entries()].map(([k,v]) => `${k}=${v instanceof File ? v.name : v}`).join('&'), url);
        if (body instanceof Blob) return decideWarnOnly(await body.text(), url);
        if (body instanceof ArrayBuffer) return decideWarnOnly(new TextDecoder().decode(body), url);
        return true; // unsupported types: let through
      };
      scanBody().then(ok => ok && proceed());
      return;
    }
    return proceed();
  };

  // Form submissions with comprehensive event handling
  const _formSubmit = HTMLFormElement.prototype.submit;
  const _formRequestSubmit = HTMLFormElement.prototype.requestSubmit;
  
  HTMLFormElement.prototype.submit = function(){
    const action = this.action || location.href;
    if (hostMatches(action)) {
      const payload = new URLSearchParams(new FormData(this)).toString();
      decideWarnOnly(payload, action).then(ok => {
        if (ok) _formSubmit.call(this);
      });
      return;
    }
    return _formSubmit.call(this);
  };
  
  if (_formRequestSubmit) {
    HTMLFormElement.prototype.requestSubmit = function(submitter){
      const action = this.action || location.href;
      if (hostMatches(action)) {
        const payload = new URLSearchParams(new FormData(this)).toString();
        decideWarnOnly(payload, action).then(ok => {
          if (ok) _formRequestSubmit.call(this, submitter);
        });
        return;
      }
      return _formRequestSubmit.call(this, submitter);
    };
  }
  
  // Event-based form submission (covers all programmatic submits)
  function onDocumentSubmit(e){
    const form = e.target;
    if (!form || form.tagName !== 'FORM') return;

    const action = form.action || location.href;
    if (hostMatches(action)) {
      e.preventDefault();
      const payload = new URLSearchParams(new FormData(form)).toString();
      decideWarnOnly(payload, action).then(ok => {
        if (ok) {
          document.removeEventListener('submit', onDocumentSubmit, true);
          form.submit(); // native submit
          document.addEventListener('submit', onDocumentSubmit, true);
        }
      });
    }
  }
  document.addEventListener('submit', onDocumentSubmit, true);

  // WebSocket with class extension instead of function wrapper
  const OriginalWebSocket = window.WebSocket;
  
  class DLPWebSocket extends OriginalWebSocket {
    constructor(url, protocols) {
      super(url, protocols);
      this.__dlp_url = url;
    }
    
    send(data) {
      if (this.__dlp_url && hostMatches(this.__dlp_url) && typeof data === 'string') {
        decideWarnOnly(data, this.__dlp_url).then(ok => {
          if (ok) super.send(data);
        });
        return;
      }
      return super.send(data);
    }
  }
  
  // Copy static properties
  Object.setPrototypeOf(DLPWebSocket.prototype, OriginalWebSocket.prototype);
  Object.setPrototypeOf(DLPWebSocket, OriginalWebSocket);
  for (const key of Object.getOwnPropertyNames(OriginalWebSocket)) {
    if (key !== 'length' && key !== 'name' && key !== 'prototype') {
      DLPWebSocket[key] = OriginalWebSocket[key];
    }
  }
  
  window.WebSocket = DLPWebSocket;

  // Debounced input scanning for real-time editing
  let inputDebouncer = null;
  const INPUT_DEBOUNCE_MS = 500;
  
  function scanInputContent(element, text) {
    // Only scan if we're on a target site and text is substantial
    if (!hostMatches(location.href) || !text || text.length < 20) return;
    
    const result = detector.detect(text);
    const findings = result.findings.filter(f => f.severity !== 'LOW');
    
    if (findings.length > 0) {
      // Visual indicator only - don't block typing
      element.style.borderColor = '#f59e0b';
      element.title = `Sensitive data detected: ${findings.map(f => f.type).join(', ')}`;
      setTimeout(() => {
        element.style.borderColor = '';
        element.title = '';
      }, 3000);
    }
  }
  
  function handleInput(e) {
    const element = e.target;
    if (!element) return;
    
    let text = '';
    if (element.value) {
      text = element.value;
    } else if (element.isContentEditable) {
      text = element.textContent || element.innerText || '';
    }
    
    if (!text) return;
    
    clearTimeout(inputDebouncer);
    inputDebouncer = setTimeout(() => {
      scanInputContent(element, text);
    }, INPUT_DEBOUNCE_MS);
  }
  
  // Add input event listeners
  document.addEventListener('input', handleInput, true);
  document.addEventListener('paste', (e) => {
    setTimeout(() => handleInput(e), 10); // Let paste complete first
  }, true);
  
  console.log('AI Data Leak Detector: Page hooks installed');
})();