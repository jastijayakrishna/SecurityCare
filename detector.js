// Expose globally in page-world (no exports)
class SensitiveDataDetector {
  constructor() {
    this.RE = {
      MONGODB: /mongodb(?:\+srv)?:\/\/[^:\s]+:[^@\s]+@[^/\s]+/gi,
      POSTGRES: /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^/\s]+/gi,
      MYSQL: /mysql:\/\/[^:\s]+:[^@\s]+@[^/\s]+/gi,

      AWS: /AKIA[0-9A-Z]{16}/g,
      OPENAI: /sk-[A-Za-z0-9]{48}/g,
      ANTHROPIC: /sk-ant-[A-Za-z0-9]{40,120}/g,
      GITHUB: /ghp_[A-Za-z0-9]{36}/g,
      STRIPE: /sk_(?:test|live)_[A-Za-z0-9]{24,}/g,

      PRIV: /-----BEGIN (?:RSA|OPENSSH|PGP) PRIVATE KEY-----[\s\S]*?-----END [\s\S]*? PRIVATE KEY-----/g,

      // Tight SSN (no 000/666, valid grouping)
      SSN: /\b(?!000|666)(?:[0-8]\d{2})[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b/g,

      EMAIL: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
      PHONE: /\b(\+?\d{1,3}[-.]?)?\(?\d{3}\)?[-.]?\d{3}[-.]?\d{4}\b/g,

      JWT: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
      CC: /\b(?:\d[ -]*?){13,19}\b/g,
      B64: /\b[A-Za-z0-9+/_-]{20,}={0,2}\b/g
    };

    this.entropyThreshold = 4.5;
    this.startTime = 0;
    this.timeBudgetMs = 50; // hard timebox
    this.maxDepth = 1;      // encoded-decoding recursion guard
  }

  detect(text, depth = 0) {
    this.startTime = this.startTime || performance.now();
    const findings = [];
    const normalized = this.normalizeText(text);
    const chunks = this.chunkText(normalized, 10000);

    const push = (type, val, severity='HIGH', confidence=0.95) => findings.push({ type, value: val, severity, confidence });
    const overBudget = () => (performance.now() - this.startTime) > this.timeBudgetMs;

    for (const chunk of chunks) {
      // DB URLs
      for (const m of chunk.match(this.RE.MONGODB) || []) push('DB_URL', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.POSTGRES) || []) push('DB_URL', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.MYSQL) || []) push('DB_URL', m, 'CRITICAL');

      // Keys/tokens
      for (const m of chunk.match(this.RE.AWS) || []) push('AWS_KEY', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.OPENAI) || []) push('OPENAI_KEY', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.ANTHROPIC) || []) push('ANTHROPIC_KEY', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.GITHUB) || []) push('GITHUB_TOKEN', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.STRIPE) || []) push('STRIPE_KEY', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.PRIV) || []) push('PRIVATE_KEY', m, 'CRITICAL');

      // PII
      for (const m of chunk.match(this.RE.SSN) || []) push('SSN', m, 'CRITICAL');
      for (const m of chunk.match(this.RE.EMAIL) || []) push('EMAIL', m, 'MEDIUM');
      for (const m of chunk.match(this.RE.PHONE) || []) push('PHONE', m, 'MEDIUM');

      // CC with Luhn
      for (const m of (chunk.match(this.RE.CC) || [])) if (this.luhnCheck(m)) push('CREDIT_CARD', m, 'CRITICAL');

      // JWT (warn-only for now)
      for (const m of chunk.match(this.RE.JWT) || []) push('JWT', m, 'HIGH');

      // High-entropy
      for (const m of chunk.match(this.RE.B64) || []) if (this.looksSecret(m)) push('HIGH_ENTROPY', m, 'HIGH');

      if (overBudget()) break;
    }

    // Encoded data (bounded)
    if (!overBudget() && depth < this.maxDepth) {
      const enc = this.detectEncodedData(normalized, depth+1);
      findings.push(...enc);
    }

    const elapsed = performance.now() - (this.startTime);
    return { findings, blocked: false, elapsed };
  }

  luhnCheck(s){ const d=s.replace(/\D/g,''); if(d.length<13||d.length>19) return false; let sum=0,alt=false;
    for(let i=d.length-1;i>=0;i--){ let n=d.charCodeAt(i)-48; if(alt){n*=2; if(n>9)n-=9} sum+=n; alt=!alt; } return sum%10===0; }

  looksSecret(str){
    if (/^[a-f0-9]+$/i.test(str)) return false;
    if (/^[A-Z0-9_]+$/.test(str)) return false;
    const e = this.calculateEntropy(str); const L = str.length;
    return e > 4.5 && L > 32 && L < 256;
  }

  calculateEntropy(str){ const f=Object.create(null); for(const c of str) f[c]=(f[c]||0)+1;
    let H=0,L=str.length; for(const k in f){ const p=f[k]/L; H-=p*Math.log2(p);} return H; }

  detectEncodedData(text, depth){
    const out=[];
    // Base64 (bounded)
    for (const m of text.match(this.RE.B64) || []) {
      try { const dec = atob(m.replace(/-/g,'+').replace(/_/g,'/'));
        const nested = this.detect(dec, depth);
        if (nested.findings.length) out.push({ type:'ENCODED_SENSITIVE_DATA', encoding:'base64', severity:'HIGH', nested: nested.findings.slice(0,10) });
      } catch {}
    }
    // URL-encoded (one pass)
    if (/%[0-9A-F]{2}/i.test(text)) {
      try{ const dec = decodeURIComponent(text);
        if (dec !== text) {
          const nested = this.detect(dec, depth);
          if (nested.findings.length) out.push({ type:'URL_ENCODED_SENSITIVE_DATA', severity:'MEDIUM', nested: nested.findings.slice(0,10) });
        }
      }catch{}
    }
    return out;
  }

  normalizeText(t){ return t.replace(/[\u200B-\u200D\uFEFF]/g,'').normalize('NFKC'); }
  chunkText(t, size){ const a=[]; for(let i=0;i<t.length;i+=size) a.push(t.slice(i,i+size)); return a; }
}

if (typeof module !== 'undefined') { module.exports = { SensitiveDataDetector }; }