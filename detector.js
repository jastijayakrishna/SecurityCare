// Expose globally in page-world (no exports)
class SensitiveDataDetector {
  constructor() {
    // Zero-width character regex
    this.zeroWidthRE = /[\u200B-\u200D\u2060\uFEFF]/g;
    
    // Performance limits
    this.maxDecodeDepth = 2;
    this.maxDecodeBytes = 8192;
    this.entropyThreshold = 4.5;
    this.startTime = 0;
    this.timeBudgetMs = 50;
    this.maxMatchesPerPattern = 100;
    this.maxTotalMatches = 1000;
    
    // Core patterns
    this.RE = {
      // Database URLs
      MONGODB: /mongodb(?:\+srv)?:\/\/[^:\s]+:[^@\s]+@[^/\s]+/gi,
      POSTGRES: /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^/\s]+/gi,
      MYSQL: /mysql:\/\/[^:\s]+:[^@\s]+@[^/\s]+/gi,

      // Strong API key prefixes
      AWS_ACCESS_KEY: /\bAKIA[0-9A-Z]{16}\b/g,
      OPENAI: /\bsk-[A-Za-z0-9]{48}\b/g,
      ANTHROPIC: /\bsk-ant-[A-Za-z0-9]{40,120}\b/g,
      GITHUB: /\b(ghp_|gho_|ghu_|ghs_|ghr_|glpat-)[A-Za-z0-9_]{36,255}\b/g,
      STRIPE: /\bsk_(?:test|live)_[A-Za-z0-9]{24,}\b/g,
      SLACK: /\bxox[baprs](?:-[A-Za-z0-9-]{6,}){2,4}\b/g,

      // Private keys
      PRIVATE_KEY: /-----BEGIN (?:RSA|OPENSSH|EC|PGP) PRIVATE KEY-----[\s\S]*?-----END [\s\S]*? PRIVATE KEY-----/g,
      PRIVATE_KEY_GENERIC: /-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/g,

      // Basic patterns
      EMAIL: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
      
      // Credit card brands
      VISA: /\b4(?:\d[ -]?){12}(?:\d{3}[ -]?)?\b/g,
      MASTERCARD: /\b(?:5[1-5]\d{2}|22[2-9]\d|2[3-6]\d{2}|27[01]\d|2720)[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b/g,
      AMEX: /\b3[47]\d{2}[\s\-]?\d{6}[\s\-]?\d{5}\b/g,
      DISCOVER: /\b(?:6011|65\d{2}|64[4-9]\d)[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b/g,

      // Generic patterns (require validation)
      CC_GENERIC: /\b(?:\d[\s\-]?){13,19}\b/g,
      AWS_SECRET: /\b[0-9A-Za-z\/+=]{40}\b/g,
      JWT: /\bey[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b/g,
      
      // Context-dependent patterns
      UUID: /\b[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b/g,
      HIGH_ENTROPY: /\b[a-zA-Z0-9_\-\/+=]{16,}\b/g,
      
      // Base64/encoded
      BASE64: /\b[A-Za-z0-9+\/_-]{20,}={0,2}\b/g,
      URL_ENCODED: /(?:%[0-9A-Fa-f]{2})+/g,
      BASE32: /\b[2-7A-Z]{16,}\b/g,
      HEX: /\b[0-9a-fA-F]{32,}\b/g,

      // IBAN
      IBAN: /\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}([A-Z0-9]?){0,16}\b/g,
      
      // US Routing Number
      ROUTING: /\b[0-9]{9}\b/g,
      
      // Source-code/ENV/K8s/JSON/XML patterns
      ASSIGNMENT: /(?:const|let|var|\w+)\s+\w*(?:key|secret|token|password)\s*=\s*["']([^"']+)["']/gi,
      ENV_VAR: /\b[A-Z_]{2,}=(["']?).{8,}\1/g,
      K8S_SECRET: /\bkind:\s*Secret\b[\s\S]{0,200}\bdata:\b/gi,
      XML_SECRET: /<(password|secret|token|key)[^>]*>([^<]+)<\/\1>/gi
    };

    // SSN patterns with context requirements
    this.ssnPatterns = [
      { re: /\b\d{3}-\d{2}-\d{4}\b/g },
      { re: /\b\d{3}\s\d{2}\s\d{4}\b/g },
      { re: /\b\d{9}\b/g, ctx: /\b(ssn|social\s+security)\b/i }
    ];

    // Phone patterns
    this.phonePatterns = [
      /\b\+\d{1,3}[\s\-\.]?\(?\d{3}\)?[\s\-\.]?\d{3}[\s\-\.]?\d{4}\b/g,
      /\b\(\d{3}\)\s?\d{3}[\s\-\.]?\d{4}\b/g,
      /\b\d{3}[\s\-\.]\d{3}[\s\-\.]\d{4}\b/g
    ];
  }

  // 1) Fixed normalization
  normalizeText(text) {
    // 1) Unicode normalize & strip zero-widths
    let t = (text || '').normalize('NFKC').replace(this.zeroWidthRE, '');
    // 2) Collapse whitespace for non-code scans
    t = t.replace(/\s+/g, ' ');
    // 3) Keep characters needed for emails/URLs/tokens
    // Allowed extras: @ . - + ' % = : _ & ? / \
    t = t.replace(/[^0-9A-Za-z@\.\-\+\%'=:_&?\/\\\s]/g, ' ');
    return t.trim();
  }

  chunkText(t, size) { 
    const a = []; 
    for (let i = 0; i < t.length; i += size) a.push(t.slice(i, i + size)); 
    return a; 
  }

  // 2) Safe match collection with indices
  *execAll(re, text) { 
    let m; 
    while ((m = re.exec(text)) !== null) yield m; 
  }

  pushFinding(findings, {type, subtype, value, severity, confidence, index, text}) {
    if (findings.length >= this.maxTotalMatches) return;
    const start = Math.max(0, index - 20);
    const end = Math.min(text.length, index + String(value).length + 20);
    const snippet = text.slice(start, end);
    findings.push({ 
      type, 
      subtype: subtype || '', 
      value: this.maskValue(value), 
      severity, 
      confidence, 
      index, 
      snippet 
    });
  }

  // 3) Context gating
  isSecretContext(text, iStart, iEnd) {
    const ctx = text.slice(Math.max(0, iStart - 48), Math.min(text.length, iEnd + 48));
    const secretCtx = /\b(password|passwd|pwd|secret|token|bearer|auth(entication|orization)?|apikey|api[_-]?key|x-api-key|sk_(test|live)?_|xox[baprs]-|ghp_|gho_|glpat-|AKIA|aws[_-]?secret[_-]?access[_-]?key|private[_-]?key|-----BEGIN|ssh-|PGPASSWORD|DATABASE_URL|connection\s?string|client[_-]?secret|sas|sig=)\b/i;
    return secretCtx.test(ctx);
  }

  // Validators
  validateSSN(ssn) {
    const s = ssn.replace(/\D/g, '');
    if (s.length !== 9) return false;
    // Allow test SSNs for demo purposes, block only obvious invalid ones
    if (s === '000000000' || s === '999999999') return false;
    if (s.startsWith('000') || s.startsWith('666')) return false;
    if (s.substring(3, 5) === '00') return false;
    if (s.substring(5, 9) === '0000') return false;
    return true;
  }

  luhnCheck(s) {
    const d = s.replace(/\D/g, '');
    if (d.length < 13 || d.length > 19) return false;
    let sum = 0, alt = false;
    for (let i = d.length - 1; i >= 0; i--) {
      let n = d.charCodeAt(i) - 48;
      if (alt) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  validatePhone(phone) {
    const cleaned = phone.replace(/\D/g, '');
    return cleaned.length >= 10 && cleaned.length <= 15;
  }

  validateRoutingNumber(rn) {
    const s = rn.replace(/\D/g, '');
    if (s.length !== 9) return false;
    const w = [3, 7, 1, 3, 7, 1, 3, 7, 1];
    const sum = s.split('').reduce((a, d, i) => a + w[i] * (+d), 0);
    return sum % 10 === 0;
  }

  validateIBAN(iban) {
    const cleaned = iban.replace(/\s+/g, '').toUpperCase();
    if (cleaned.length < 15 || cleaned.length > 34) return false;
    const rearr = cleaned.slice(4) + cleaned.slice(0, 4);
    const expanded = rearr.replace(/[A-Z]/g, c => (c.charCodeAt(0) - 55).toString());
    let rem = 0;
    for (const ch of expanded) rem = (rem * 10 + (ch.charCodeAt(0) - 48)) % 97;
    return rem === 1;
  }

  // JWT validation
  isLikelyJWT(str) {
    const parts = str.split('.');
    if (parts.length !== 3) return false;
    try {
      const b64u = s => atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
      const hdr = JSON.parse(b64u(parts[0]));
      const pld = JSON.parse(b64u(parts[1]));
      return typeof hdr.alg === 'string' && (pld.exp || pld.iat);
    } catch {
      return false;
    }
  }

  // 6) Entropy with context
  detectHighEntropyStrings(text, findings) {
    let count = 0;
    const seen = new Set(findings.map(f => f.value || ''));
    
    for (const m of this.execAll(this.RE.HIGH_ENTROPY, text)) {
      if (count >= 50) break;
      const w = m[0];
      if (seen.has(this.maskValue(w))) continue;
      const H = this.calculateEntropy(w);
      if (H <= this.entropyThreshold) continue;
      const hasPrefix = /^(sk_|xox[baprs]-|ghp_|gho_|glpat-|pat_[a-z0-9]+_)/i.test(w);
      if (!hasPrefix && !this.isSecretContext(text, m.index, m.index + w.length)) continue;
      
      this.pushFinding(findings, {
        type: 'HIGH_ENTROPY',
        value: w,
        severity: hasPrefix ? 'HIGH' : 'MEDIUM',
        confidence: 0.8,
        index: m.index,
        text
      });
      count++;
    }
  }

  calculateEntropy(str) {
    const f = Object.create(null);
    for (const c of str) f[c] = (f[c] || 0) + 1;
    let H = 0, L = str.length;
    for (const k in f) {
      const p = f[k] / L;
      H -= p * Math.log2(p);
    }
    return H;
  }

  // 7) Encoded data detection
  detectEncodedData(text, depth = 0) {
    const findings = [];
    if (depth >= this.maxDecodeDepth) return findings;

    const tryNested = (decoded, encoding) => {
      const printable = decoded.replace(/[^\x20-\x7E]/g, '').length / Math.max(1, decoded.length);
      if (decoded.length > this.maxDecodeBytes || printable < 0.6) return;
      const nested = this.detect(decoded, depth + 1);
      if (nested.findings.length) {
        findings.push({
          type: 'ENCODED_SENSITIVE_DATA',
          subtype: encoding,
          severity: 'CRITICAL',
          confidence: 0.95,
          nested: nested.findings.slice(0, 10)
        });
      }
    };

    // Base64/base64url blobs
    for (const m of this.execAll(this.RE.BASE64, text)) {
      const blob = m[0].replace(/-/g, '+').replace(/_/g, '/');
      try { tryNested(atob(blob), 'base64'); } catch { }
    }

    // URL-encoded fragments
    for (const m of this.execAll(this.RE.URL_ENCODED, text)) {
      try { tryNested(decodeURIComponent(m[0]), 'url'); } catch { }
    }
    
    // Check for URL parameter-style encoding (key=value%XX...)
    for (const m of this.execAll(/=([^&\s]*%[0-9A-Fa-f]{2}[^&\s]*)/g, text)) {
      try { 
        const decoded = decodeURIComponent(m[1]);
        if (decoded !== m[1]) {
          tryNested(decoded, 'url-param');
        }
      } catch { }
    }

    // Base32 clusters (common for TOTP or obfuscation)
    for (const m of this.execAll(this.RE.BASE32, text)) {
      if (this.isSecretContext(text, m.index, m.index + m[0].length)) {
        this.pushFinding(findings, {
          type: 'BASE32_BLOB',
          value: m[0],
          severity: 'MEDIUM',
          confidence: 0.6,
          index: m.index,
          text
        });
      }
    }

    // Hex clusters (only with context)
    for (const m of this.execAll(this.RE.HEX, text)) {
      if (!this.isSecretContext(text, m.index, m.index + m[0].length)) continue;
      this.pushFinding(findings, {
        type: 'HEX_BLOB',
        value: m[0],
        severity: 'MEDIUM',
        confidence: 0.6,
        index: m.index,
        text
      });
    }

    return findings;
  }

  // 9) Proper masking
  maskValue(value) {
    const v = String(value);
    // Emails
    if (/@/.test(v)) {
      const [u, d] = v.split('@');
      const u2 = u.length <= 2 ? u[0] + '*' : u[0] + '***' + u.slice(-1);
      const d2 = d.includes('.') ? d.replace(/^(.).+(\..*)$/, (_, a, b) => a + '***' + b.slice(-2)) : d;
      return `${u2}@${d2}`;
    }
    // Very short
    if (v.length <= 8) return '*'.repeat(v.length);
    // Obvious prefixes (e.g., sk_live_) keep prefix only
    const pref = v.match(/^(sk-|sk_(?:live|test)_|xox[baprs]-|ghp_|gho_|glpat-|AKIA)/i);
    if (pref) return pref[0] + '***' + v.slice(-4);
    // Default first/last 4
    return v.slice(0, 4) + '*'.repeat(Math.max(0, v.length - 8)) + v.slice(-4);
  }

  // 10) Dedup and policy
  coalesceFindings(list) {
    const seen = new Set();
    return list.filter(f => {
      const key = `${f.type}|${f.subtype || ''}|${f.value}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  policyEngine(findings) {
    const types = new Set(findings.map(f => f.type));
    if (types.has('PRIVATE_KEY')) return true;
    if (findings.some(f => f.severity === 'CRITICAL')) return true;
    return false;
  }

  // Main detection method
  detect(text, depth = 0) {
    if (depth === 0) this.startTime = performance.now();
    
    const findings = [];
    
    // Raw PEM before normalization
    for (const m of this.execAll(this.RE.PRIVATE_KEY, String(text))) {
      this.pushFinding(findings, { 
        type: 'PRIVATE_KEY', 
        value: m[0], 
        severity: 'CRITICAL', 
        confidence: 1.0, 
        index: m.index || 0, 
        text: String(text) 
      });
    }
    for (const m of this.execAll(this.RE.PRIVATE_KEY_GENERIC, String(text))) {
      this.pushFinding(findings, { 
        type: 'PRIVATE_KEY', 
        value: m[0], 
        severity: 'CRITICAL', 
        confidence: 1.0, 
        index: m.index || 0, 
        text: String(text) 
      });
    }
    
    const normalized = this.normalizeText(text);
    const chunks = this.chunkText(normalized, 10000);

    const overBudget = () => (performance.now() - this.startTime) > this.timeBudgetMs;

    for (const chunk of chunks) {
      // Per-regex cap helper
      const cap = (re, handle) => { 
        let i = 0; 
        for (const m of this.execAll(re, chunk)) { 
          if (i++ >= this.maxMatchesPerPattern) break; 
          handle(m); 
        } 
      };
      // Database URLs
      cap(this.RE.MONGODB, m => this.pushFinding(findings, {
        type: 'DB_URL', subtype: 'mongodb', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));
      cap(this.RE.POSTGRES, m => this.pushFinding(findings, {
        type: 'DB_URL', subtype: 'postgres', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));
      cap(this.RE.MYSQL, m => this.pushFinding(findings, {
        type: 'DB_URL', subtype: 'mysql', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));

      // Strong API keys
      cap(this.RE.AWS_ACCESS_KEY, m => this.pushFinding(findings, {
        type: 'API_KEY', subtype: 'aws', value: m[0], severity: 'HIGH',
        confidence: 0.95, index: m.index, text: chunk
      }));
      cap(this.RE.OPENAI, m => this.pushFinding(findings, {
        type: 'OPENAI_KEY', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));
      cap(this.RE.ANTHROPIC, m => this.pushFinding(findings, {
        type: 'ANTHROPIC_KEY', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));
      cap(this.RE.GITHUB, m => this.pushFinding(findings, {
        type: 'GITHUB_TOKEN', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));
      cap(this.RE.STRIPE, m => this.pushFinding(findings, {
        type: 'STRIPE_KEY', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));
      cap(this.RE.SLACK, m => this.pushFinding(findings, {
        type: 'API_KEY', subtype: 'slack', value: m[0], severity: 'CRITICAL',
        confidence: 1.0, index: m.index, text: chunk
      }));

      // AWS secret with context
      cap(this.RE.AWS_SECRET, m => {
        const hasCtx = this.isSecretContext(chunk, m.index, m.index + m[0].length);
        const around = chunk.slice(Math.max(0, m.index - 120), Math.min(chunk.length, m.index + 120));
        const hasAKIA = /\bAKIA[0-9A-Z]{16}\b/.test(around);
        if (!(hasCtx || hasAKIA)) return;
        this.pushFinding(findings, {
          type: 'API_KEY', subtype: 'awsSecret', value: m[0], severity: 'CRITICAL',
          confidence: 0.93, index: m.index, text: chunk
        });
      });

      // 4) SSN with context
      for (const pattern of this.ssnPatterns) {
        cap(pattern.re, m => {
          if (pattern.ctx && !pattern.ctx.test(chunk.slice(Math.max(0, m.index - 40), m.index + 40))) return;
          if (this.validateSSN(m[0])) {
            this.pushFinding(findings, {
              type: 'SSN', value: m[0], severity: 'CRITICAL',
              confidence: 1.0, index: m.index, text: chunk
            });
          }
        });
      }

      // Email
      cap(this.RE.EMAIL, m => this.pushFinding(findings, {
        type: 'EMAIL', value: m[0], severity: 'MEDIUM',
        confidence: 0.9, index: m.index, text: chunk
      }));

      // Phone with context sensitivity
      for (const phoneRe of this.phonePatterns) {
        cap(phoneRe, m => {
          if (!this.validatePhone(m[0])) return;
          const around = chunk.slice(Math.max(0, m.index - 40), Math.min(chunk.length, m.index + 40));
          const hasContext = /\b(phone|mobile|call|tel|contact)\b/i.test(around);
          this.pushFinding(findings, {
            type: 'PHONE', value: m[0], 
            severity: hasContext ? 'HIGH' : 'MEDIUM',
            confidence: hasContext ? 0.9 : 0.6, 
            index: m.index, text: chunk
          });
        });
      }

      // Credit cards - brand specific
      const ccBrands = [
        { re: this.RE.VISA, brand: 'visa' },
        { re: this.RE.MASTERCARD, brand: 'mastercard' },
        { re: this.RE.AMEX, brand: 'amex' },
        { re: this.RE.DISCOVER, brand: 'discover' }
      ];
      for (const { re, brand } of ccBrands) {
        cap(re, m => {
          if (this.luhnCheck(m[0])) {
            this.pushFinding(findings, {
              type: 'CREDIT_CARD', subtype: brand, value: m[0], severity: 'CRITICAL',
              confidence: 0.98, index: m.index, text: chunk
            });
          }
        });
      }

      // Generic CC with context requirement
      cap(this.RE.CC_GENERIC, m => {
        const cleaned = m[0].replace(/\D/g, '');
        if (cleaned.length < 13 || cleaned.length > 19) return;
        if (!this.luhnCheck(cleaned)) return;
        if (!this.isSecretContext(chunk, m.index, m.index + m[0].length)) return;
        this.pushFinding(findings, {
          type: 'CREDIT_CARD', value: m[0], severity: 'CRITICAL',
          confidence: 0.98, index: m.index, text: chunk
        });
      });

      // JWT validation
      cap(this.RE.JWT, m => {
        if (!this.isLikelyJWT(m[0])) return;
        this.pushFinding(findings, {
          type: 'JWT', value: m[0], severity: 'HIGH',
          confidence: 0.9, index: m.index, text: chunk
        });
      });

      // UUID with context
      cap(this.RE.UUID, m => {
        if (!this.isSecretContext(chunk, m.index, m.index + m[0].length)) return;
        this.pushFinding(findings, {
          type: 'GUID_IN_SECRET_CONTEXT', value: m[0], severity: 'MEDIUM',
          confidence: 0.7, index: m.index, text: chunk
        });
      });

      // IBAN
      cap(this.RE.IBAN, m => {
        if (this.validateIBAN(m[0])) {
          this.pushFinding(findings, {
            type: 'IBAN', value: m[0], severity: 'HIGH',
            confidence: 0.95, index: m.index, text: chunk
          });
        }
      });

      // US Routing
      cap(this.RE.ROUTING, m => {
        if (this.validateRoutingNumber(m[0])) {
          this.pushFinding(findings, {
            type: 'ROUTING_NUMBER', value: m[0], severity: 'HIGH',
            confidence: 0.95, index: m.index, text: chunk
          });
        }
      });

      // High entropy detection
      this.detectHighEntropyStrings(chunk, findings);

      // Source-code/ENV/K8s/JSON/XML patterns
      cap(this.RE.ASSIGNMENT, m => {
        if (m[1] && m[1].length >= 8) {
          this.pushFinding(findings, {
            type: 'CODE_SECRET', subtype: 'assignment', value: m[1], severity: 'HIGH',
            confidence: 0.8, index: m.index + (m[0].indexOf(m[1])), text: chunk
          });
        }
      });
      
      cap(this.RE.ENV_VAR, m => {
        const value = m[0].split('=')[1];
        if (value && value.length >= 8) {
          this.pushFinding(findings, {
            type: 'ENV_SECRET', value: value, severity: 'MEDIUM',
            confidence: 0.7, index: m.index + m[0].indexOf(value), text: chunk
          });
        }
      });
      
      for (const m of this.execAll(/\bkind:\s*Secret\b[\s\S]{0,200}\bdata:\b/gi, chunk)) {
        this.pushFinding(findings, {
          type: 'K8S_SECRET', value: 'Kubernetes Secret section', severity: 'HIGH',
          confidence: 0.9, index: m.index, text: chunk
        });
      }
      
      cap(this.RE.XML_SECRET, m => {
        if (m[2] && m[2].length >= 4) {
          this.pushFinding(findings, {
            type: 'XML_SECRET', subtype: m[1].toLowerCase(), value: m[2], severity: 'MEDIUM',
            confidence: 0.7, index: m.index + m[0].indexOf(m[2]), text: chunk
          });
        }
      });

      // JSON secret scan
      try {
        for (const jm of this.execAll(/\{[^{}]*\}/g, chunk)) {
          try {
            const obj = JSON.parse(jm[0]);
            for (const [k, v] of Object.entries(obj)) {
              if (typeof v === 'string' && v.length >= 8 && /password|secret|token|key/i.test(k)) {
                this.pushFinding(findings, {
                  type: 'JSON_SECRET', subtype: k.toLowerCase(), value: v, severity: 'MEDIUM',
                  confidence: 0.8, index: jm.index + jm[0].indexOf(v), text: chunk
                });
              }
            }
          } catch {} // skip non-JSON lookalikes
        }
      } catch {}

      // Short circuit on critical findings
      if (findings.filter(f => f.severity === 'CRITICAL').length >= 5) break;
      if (overBudget()) break;
    }

    // Encoded data detection
    if (!overBudget() && depth < this.maxDecodeDepth) {
      const encodedFindings = this.detectEncodedData(normalized, depth + 1);
      findings.push(...encodedFindings);
    }

    const elapsed = performance.now() - this.startTime;
    const dedupedFindings = this.coalesceFindings(findings);

    return {
      findings: dedupedFindings,
      blocked: this.policyEngine(dedupedFindings),
      elapsed
    };
  }
}

if (typeof module !== 'undefined') { module.exports = { SensitiveDataDetector }; }