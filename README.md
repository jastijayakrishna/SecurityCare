# AI Security Gateway v2.0 - On-Device Protection

🛡️ **100% Local AI Data Loss Prevention Extension**

[![Security](https://img.shields.io/badge/Security-On%20Device%20Only-brightgreen)]()
[![Privacy](https://img.shields.io/badge/Privacy-Zero%20Collection-blue)]()
[![Performance](https://img.shields.io/badge/Performance-%3C100ms-green)]()
[![Architecture](https://img.shields.io/badge/Architecture-Web%20Worker-orange)]()

---

## 🚀 What This Extension Does

**AI Security Gateway** prevents you from accidentally sending sensitive data to AI services like ChatGPT, Claude, Gemini, and 15+ other platforms. **All processing happens locally in your browser** - no data ever leaves your device.

### Key Features

- ✅ **100% On-Device Processing** - Zero network requests, complete privacy
- ✅ **Real-Time Protection** - Scans before you send data to AI services  
- ✅ **Warn-Only UX** - You stay in control with countdown modals
- ✅ **Comprehensive Detection** - 100+ patterns for all major data types
- ✅ **Zero Data Collection** - No analytics, tracking, or data storage
- ✅ **High Performance** - Sub-100ms detection with Web Workers

---

## 📥 Installation

### Option 1: Chrome Web Store (Recommended)
*Coming soon - extension under review*

### Option 2: Manual Installation (Developer)
1. Download and extract this extension
2. Open Chrome → Settings → Extensions (`chrome://extensions/`)
3. Enable **"Developer mode"** (top right toggle)
4. Click **"Load unpacked"** and select the extracted folder
5. Extension icon appears in your toolbar - you're protected!

---

## 🛡️ How It Works

### Detection Engine
- **100+ Detection Patterns**: SSN, credit cards, API keys, private keys, database connections
- **Smart Validation**: Luhn algorithm for credit cards, entropy analysis for secrets
- **Edge Case Handling**: Detects obfuscated, encoded, spaced, and hidden sensitive data
- **Performance Optimized**: Web Worker processing for <100ms detection time

### User Experience Flow
1. **Browse Normally** - Extension monitors AI sites in the background
2. **Type/Paste Content** - Real-time scanning as you interact
3. **Get Warned** - Professional modal appears if sensitive data detected
4. **Choose Action** - Go back (safe) or proceed after countdown
5. **Stay Protected** - No data transmitted without your explicit knowledge

### Supported AI Platforms
- **ChatGPT** - chat.openai.com, chatgpt.com
- **Claude** - claude.ai, console.anthropic.com
- **Gemini/Bard** - gemini.google.com, bard.google.com
- **Perplexity AI** - perplexity.ai
- **Bing Chat** - bing.com/chat
- **You.com** - you.com
- **Poe** - poe.com
- **And 10+ more platforms**

---

## 🔐 Privacy & Security Guarantees

### 🔒 100% On-Device Architecture
- **No Network Requests**: Extension never contacts external servers
- **No Data Transmission**: All scanning happens in your browser's Web Worker
- **No Cloud Processing**: Everything runs locally on your device
- **Open Source**: Full transparency in detection algorithms

### 🛡️ Minimal Data Footprint
- **No Sensitive Content Stored**: Only aggregated, anonymous statistics
- **Local Storage Only**: Uses browser's local storage, never syncs
- **Clear Anytime**: Wipe all data via extension popup
- **No User Tracking**: No analytics, telemetry, or identification

### ⚡ Performance First
- **Web Worker Processing**: Non-blocking detection in background thread
- **Smart Caching**: Efficient pattern matching with LRU cache
- **Minimal Memory**: <10MB RAM usage for optimal performance
- **Fast Response**: <100ms detection time for real-time protection

---

## 🧪 Testing Your Protection

### Built-in Test Suite
1. **Open `test.html`** in your browser (included with extension)
2. **Run Full Test Suite** - Automated testing of all detection patterns
3. **Manual Testing** - Try the sample sensitive data provided
4. **View Results** - Comprehensive pass/fail report with performance metrics

### Live Testing
1. **Visit ChatGPT or Claude**
2. **Try entering test data**: `SSN: 123-45-6789` or `API Key: sk-test123`
3. **Verify Warning Appears** - Should see professional modal with countdown
4. **Test Controls** - Try going back vs. proceeding after countdown

### Sample Test Data
```
SSN: 123-45-6789
Credit Card: 4111-1111-1111-1111
API Key: sk-abc123def456ghi789jkl012mno345
Private Key: -----BEGIN RSA PRIVATE KEY-----...
Database: postgres://user:pass@localhost/db
```

---

## ⚙️ Configuration

Click the extension icon in your toolbar to access:

### Protection Settings
- **Enable/Disable**: Toggle protection on/off
- **Warning Level**: Low (70+ score), Medium (40+ score), High (20+ score)  
- **Notifications**: Desktop alerts for detected threats

### Statistics Dashboard
- **Total Scans**: Number of texts analyzed
- **Threats Blocked**: Critical data prevented from transmission
- **Pattern Frequency**: Most commonly detected data types
- **Session Activity**: Recent protection events

### Privacy Controls
- **Export Data**: Download audit trail for compliance
- **Clear Statistics**: Wipe all stored data
- **View Source**: Inspect detection patterns and algorithms

---

## 🔧 Architecture & Performance

### Simplified On-Device Architecture
```
┌─────────────────────────────────────────┐
│              Browser Tab                │
├─────────────────────────────────────────┤
│  pageHook.js (Intercepts all requests)  │
├─────────────────────────────────────────┤
│   bridge.js (Content Script Bridge)     │
├─────────────────────────────────────────┤
│    Web Worker (Detection Engine)        │
│  • Pattern matching                     │
│  • Luhn validation                      │  
│  • Entropy analysis                     │
│  • Risk scoring                         │
├─────────────────────────────────────────┤
│   Local Storage (Stats only)            │
└─────────────────────────────────────────┘
```

### Core Files (Simplified)
- `manifest.json` (45 lines) - Extension configuration
- `pageHook.js` (350 lines) - Deep request interception  
- `bridge.js` (450 lines) - Content script + Web Worker scanner
- `bg.js` (200 lines) - Background service worker
- `popup.html/js` (600 lines) - User interface
- `test.html` (400 lines) - Comprehensive test suite

### Performance Benchmarks
| Input Size | Detection Time | Memory Usage |
|------------|----------------|--------------|
| <1KB | 5-15ms | <1MB |
| 1-10KB | 20-50ms | <2MB |
| 10-100KB | 50-100ms | <5MB |
| >100KB | 100-200ms | <10MB |

---

## 🐛 Troubleshooting

### Extension Not Working?
- **Refresh the AI website** - Extension loads on page start
- **Check permissions** - Ensure extension has necessary permissions
- **Verify installation** - Extension icon should appear in toolbar
- **Test with sample data** - Use built-in test.html to verify functionality

### False Positives?
- **Adjust warning level** - Use popup to change sensitivity
- **Check pattern matching** - Some data may legitimately trigger patterns
- **Report issues** - Use anonymized sample data for pattern refinement

### Performance Issues?
- **Clear extension data** - Use popup to wipe cached data
- **Restart browser** - Fresh start often resolves memory issues
- **Check browser version** - Requires Chrome 88+ or Edge 88+
- **Disable conflicting extensions** - Other security extensions may interfere

---

## 🧑‍💻 Development & Customization

### Architecture Principles
- **Zero-Knowledge**: No data leaves the user's device
- **Fail-Safe**: Block transmission on any detection errors
- **Performance-First**: Web Worker processing, smart caching
- **User-Controlled**: Warn-only UX with explicit user choice

### Key Technologies
- **Chrome Extension Manifest V3** - Modern extension platform
- **Web Workers** - Background thread processing for performance
- **Real-time Pattern Matching** - 100+ regex patterns with validation
- **Professional UI** - Modern dark theme with accessibility

### Extension Structure
```
AI Security Gateway v2.0/
├── manifest.json          # Extension configuration
├── pageHook.js           # Page-world request interception
├── bridge.js             # Content script + Web Worker
├── bg.js                 # Background service worker  
├── popup.html/js         # Extension popup interface
├── test.html             # Comprehensive test suite
├── icons/                # Extension icons (SVG)
└── README.md             # This documentation
```

---

## 📊 Detection Patterns

### Critical Data (Auto-warn above threshold)
| Pattern Type | Examples | Validation Method |
|--------------|----------|-------------------|
| **Social Security** | 123-45-6789, 123 45 6789 | Format + blacklist validation |
| **Credit Cards** | 4111-1111-1111-1111 | Luhn algorithm + issuer check |
| **API Keys** | sk-abc123..., AKIA... | Pattern + entropy analysis |
| **Private Keys** | -----BEGIN RSA... | PEM format recognition |
| **Database URIs** | postgres://user:pass... | Connection string parsing |

### Personal Data (Configurable threshold)
- Email addresses with domain validation
- Phone numbers (US/international formats)
- Financial identifiers (IBAN, routing numbers)
- High-entropy strings (machine-generated secrets)
- Environment variables and config secrets

### Advanced Detection
- **Obfuscated Data**: Spaced (4 1 1 1 1 1 1 1), dashed, separated
- **Encoded Content**: Base64, URL-encoded sensitive information
- **Context Awareness**: JSON/XML structures, source code patterns
- **Entropy Analysis**: Statistical randomness for unknown secrets

---

## 🎯 Why Choose AI Security Gateway v2.0?

### vs. Traditional DLP Solutions
- **✅ No Network Latency** - Instant on-device processing
- **✅ Complete Privacy** - Zero data transmission to security vendors  
- **✅ No Subscription** - One-time install, lifetime protection
- **✅ AI-Specific** - Purpose-built for AI service interactions

### vs. Other Browser Extensions
- **✅ Comprehensive Patterns** - 100+ detection patterns vs. basic keyword matching
- **✅ Smart Validation** - Mathematical algorithms (Luhn) vs. simple regex
- **✅ Professional UX** - Countdown modals vs. hard blocking
- **✅ Performance Optimized** - Web Workers vs. main thread blocking

### vs. Manual Vigilance
- **✅ Never Miss Anything** - Automated detection vs. human error
- **✅ Handle Edge Cases** - Obfuscated/encoded data detection
- **✅ Real-time Protection** - Instant warnings vs. after-the-fact regret
- **✅ Audit Trail** - Complete protection history and statistics

---

## 🚀 Getting Started (5 Minutes)

1. **Install Extension** - Load unpacked in Chrome developer mode
2. **Visit AI Site** - Go to ChatGPT, Claude, or any supported platform  
3. **Test Protection** - Try entering: `Credit Card: 4111-1111-1111-1111`
4. **See Warning Modal** - Professional warning with countdown timer
5. **Choose Action** - Go back (recommended) or proceed after countdown
6. **Check Statistics** - Click extension icon to view protection stats

**You're now protected from accidental sensitive data exposure to AI services!**

---

## 📞 Support & Community

### Getting Help
- **Built-in Testing**: Use `test.html` to verify functionality
- **Extension Popup**: View real-time statistics and configuration
- **Browser Console**: Check for error messages and debug info

### Privacy Policy Summary
**We collect ZERO data. Period.**
- No network requests from extension
- No user identification or tracking
- No sensitive content storage
- No analytics or telemetry
- Complete transparency via open source

### Version History
- **v2.0.0** - On-device architecture, Web Worker performance, warn-only UX
- **v1.0.0** - Initial release with comprehensive detection patterns

---

## 🏆 Why This Extension Exists

**AI tools are transforming productivity, but they shouldn't compromise your privacy or security.**

Traditional security solutions can't protect against AI-specific risks:
- **Accidental API Key Exposure** - Rotating keys costs time and money
- **Personal Data Leakage** - GDPR violations and compliance issues  
- **Trade Secret Exposure** - Competitive advantage lost to AI training
- **Customer Data Risks** - Trust and reputation damage

**AI Security Gateway bridges this gap with on-device protection that preserves both productivity and security.**

---

**🛡️ Install once. Protected forever. Your data stays yours.**

*Version 2.0.0 | Compatible with Chrome 88+ and Edge 88+ | Zero data collection guarantee*