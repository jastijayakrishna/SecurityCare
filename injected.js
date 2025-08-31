// Page-world script. Relies on global SensitiveDataDetector (from detector.js).
(function(){
  const detector = new SensitiveDataDetector();

  // Load AI domains (optional: keep a local fallback)
  const AI_HOSTS = new Set([
    'openai.com','anthropic.com','claude.ai','gemini.google.com','perplexity.ai','you.com',
    'bing.com','poe.com','writesonic.com','jasper.ai','copy.ai','notion.so','coda.io','airtable.com'
  ]);
  const isTarget = (url) => { try { const h=new URL(url, location.href).hostname; return [...AI_HOSTS].some(d=>h.endsWith(d)); } catch { return false; } };

  // Bridge helpers
  const askSkip = (host) => new Promise((resolve)=>{
    const id = Math.random().toString(36).slice(2);
    const onMsg = (ev)=>{ const d=ev.data; if (d && d.__ai_dlp && d.type==='shouldSkipHostResult' && d.id===id) { window.removeEventListener('message', onMsg); resolve(!!d.ok); } };
    window.addEventListener('message', onMsg);
    window.postMessage({ __ai_dlp:true, type:'shouldSkipHost', host, id }, '*');
  });
  const rememberHost = (host, ttlMs) => window.postMessage({ __ai_dlp:true, type:'rememberHost', host, ttlMs }, '*');
  const logTelemetry = (types, proceeded) => window.postMessage({ __ai_dlp:true, type:'telemetry', types, proceeded }, '*');

  // Modal (escape/backdrop + remember for 5 min)
  async function confirmModal(dest, findings, score){
    const host = (()=>{ try{ return new URL(dest, location.href).hostname; } catch { return dest; } })();
    if (await askSkip(host)) return true;

    let secs = score>=60?5:2;
    const wrap = document.createElement('div');
    wrap.style.cssText='position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:2147483647;display:flex;align-items:center;justify-content:center;padding:12px';
    const box = document.createElement('div');
    box.style.cssText='width:min(520px,96vw);background:#0f172a;color:#e2e8f0;border:1px solid #334155;border-radius:12px;padding:16px;font:14px system-ui';
    const kinds = [...new Set(findings.map(f=>f.type))];
    box.innerHTML = `
      <h3 style="margin:0 0 8px;font-size:16px">${score>=60?'High-risk data detected':'Check before sending'}</h3>
      <p style="margin:0 8px">Destination: <code>${host}</code></p>
      <p style="margin:0 8px">Detected: <strong>${kinds.join(', ')}</strong></p>
      <label style="display:flex;gap:8px;align-items:center;margin:8px">
        <input id="ai-remember" type="checkbox" /> Don't warn on this site for 5 minutes
      </label>
      <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:12px;flex-wrap:wrap">
        <button id="ai-cancel" style="padding:10px 12px;background:#1f2937;color:#e5e7eb;border:1px solid #374151;border-radius:8px">Go back</button>
        <button id="ai-send" disabled style="padding:10px 12px;background:#7c3aed;color:#fff;border:none;border-radius:8px">Send anyway (${secs})</button>
      </div>`;
    wrap.appendChild(box); document.body.appendChild(wrap);

    const sendBtn = box.querySelector('#ai-send'); const cancelBtn = box.querySelector('#ai-cancel'); const remember = box.querySelector('#ai-remember');
    const timer = setInterval(()=>{ secs--; sendBtn.textContent=`Send anyway (${secs})`; if(secs<=0){ sendBtn.disabled=false; sendBtn.textContent='Send anyway'; clearInterval(timer);} },1000);
    const cleanup = (ok)=>{ clearInterval(timer); wrap.remove(); if (ok && remember.checked) rememberHost(host, 5*60*1000); };

    return await new Promise((resolve)=>{
      cancelBtn.onclick=()=>{ cleanup(false); resolve(false); };
      sendBtn.onclick =()=>{ cleanup(true);  resolve(true);  };
      // Escape & backdrop
      const onKey = (ev)=>{ if(ev.key==='Escape'){ ev.preventDefault(); cleanup(false); resolve(false);} };
      document.addEventListener('keydown', onKey, { once:true });
      wrap.addEventListener('click', (ev)=>{ if (ev.target===wrap){ cleanup(false); resolve(false);} });
    });
  }

  // Risk scoring (align with detector severities)
  function riskScore(findings){
    const W = { PRIVATE_KEY:100, AWS_KEY:80, OPENAI_KEY:80, ANTHROPIC_KEY:80, GITHUB_TOKEN:70, STRIPE_KEY:80, DB_URL:70, CREDIT_CARD:70, JWT:60, SSN:60, HIGH_ENTROPY:40, EMAIL:10, PHONE:10 };
    let s=0; for (const f of findings) s += (W[f.type]||0);
    return Math.min(100,s);
  }
  function decisionLevel(score){ return score>=60?'red':score>=20?'amber':'green'; }

  async function decideWarnOnly(payload, dest){
    const res = detector.detect(payload);
    const findings = res.findings.filter(f => f.severity !== 'LOW');
    const score = riskScore(findings);
    if (score < 20) { logTelemetry(findings.map(f=>f.type), true); return true; }
    const ok = await confirmModal(dest, findings, score);
    logTelemetry(findings.map(f=>f.type), ok);
    return ok;
  }

  // Hook sinks
  const _fetch = window.fetch;
  window.fetch = async function(input, init={}){
    const url = typeof input==='string' ? input : input?.url;
    const body = init?.body;
    if (url && isTarget(url) && body){
      let text = '';
      if (typeof body === 'string') text = body;
      else if (body instanceof URLSearchParams) text = body.toString();
      else if (body instanceof FormData) text = [...body.entries()].map(([k,v])=>`${k}=${v}`).join('&');
      else if (body instanceof Blob) text = await body.text();
      if (text) { const ok = await decideWarnOnly(text, url); if (!ok) return new Response('Cancelled by user', { status: 499 }); }
    }
    return _fetch.apply(this, arguments);
  };

  const _open = XMLHttpRequest.prototype.open;
  const _send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(m,u){ this.__ai_url = u; return _open.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function(body){
    const url = this.__ai_url || '';
    const proceed = async () => {
      if (url && isTarget(url) && typeof body === 'string'){
        const ok = await decideWarnOnly(body, url);
        if (ok) _send.call(this, body);
      } else { _send.call(this, body); }
    };
    proceed();
  };

  const _submit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function(){
    const a = this.action || location.href;
    if (!isTarget(a)) return _submit.call(this);
    const payload = new URLSearchParams(new FormData(this)).toString();
    decideWarnOnly(payload, a).then(ok => { if (ok) _submit.call(this); });
  };
  addEventListener('submit', (e)=>{
    const f=e.target; if(!(f instanceof HTMLFormElement)) return;
    const a=f.action || location.href; if(!isTarget(a)) return;
    e.preventDefault();
    const payload = new URLSearchParams(new FormData(f)).toString();
    decideWarnOnly(payload, a).then(ok => { if (ok) f.submit(); });
  }, true);

  if (navigator.sendBeacon) {
    const _beacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function(u, data){
      // best effort: beacons are sync; rely on earlier input checks
      return _beacon(u, data);
    };
  }

  const _wsSend = WebSocket.prototype.send;
  WebSocket.prototype.send = function(data){
    try{
      const url = this.url || '';
      if (isTarget(url) && typeof data === 'string'){
        decideWarnOnly(data, url).then(ok => { if (ok) _wsSend.call(this, data); });
      } else { _wsSend.call(this, data); }
    }catch{ _wsSend.call(this, data); }
  };
})();