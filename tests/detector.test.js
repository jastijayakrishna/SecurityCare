// Polyfill for Node.js environment
global.atob = (s) => Buffer.from(s, 'base64').toString('binary');
global.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
global.performance = require('perf_hooks').performance;

const { SensitiveDataDetector } = require('../detector.js');

describe('SensitiveDataDetector', () => {
  let detector;

  beforeEach(() => {
    detector = new SensitiveDataDetector();
  });

  test('should detect AWS keys', () => {
    const text = 'My key is AKIAIOSFODNN7EXAMPLE';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('AWS_KEY');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  test('should detect OpenAI API keys', () => {
    const text = 'sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('OPENAI_KEY');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  test('should detect tight SSN format', () => {
    const text = 'SSN: 123-45-6789';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('SSN');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  test('should reject invalid SSN patterns', () => {
    const text = 'SSN: 000-45-6789'; // Invalid 000 area
    const result = detector.detect(text);
    const ssnFindings = result.findings.filter(f => f.type === 'SSN');
    expect(ssnFindings.length).toBe(0);
  });

  test('should validate credit cards with Luhn', () => {
    const text = 'Credit card: 4111-1111-1111-1111'; // Valid Luhn
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('CREDIT_CARD');
  });

  test('should reject invalid credit cards', () => {
    const text = 'Credit card: 4111-1111-1111-1112'; // Invalid Luhn
    const result = detector.detect(text);
    const ccFindings = result.findings.filter(f => f.type === 'CREDIT_CARD');
    expect(ccFindings.length).toBe(0);
  });

  test('should detect JWT tokens', () => {
    const text = 'Token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('JWT');
    expect(result.findings[0].severity).toBe('HIGH');
  });

  test('should detect database URLs', () => {
    const text = 'DB: mongodb://user:pass@cluster.mongodb.net/mydb';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('DB_URL');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  test('should handle large payloads within time budget', () => {
    const largeText = 'safe text '.repeat(100000); // ~1MB
    const result = detector.detect(largeText);
    expect(result.elapsed).toBeLessThan(200); // Realistic budget
  });

  test('should detect encoded sensitive data', () => {
    const encodedSSN = btoa('SSN: 123-45-6789');
    const text = `Encoded data: ${encodedSSN}`;
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
  });

  test('should respect depth limits for recursion', () => {
    const deeplyEncoded = btoa(btoa('SSN: 123-45-6789'));
    const text = `Deep encoded: ${deeplyEncoded}`;
    const result = detector.detect(text, 0);
    // Should not recurse too deeply
    expect(result.elapsed).toBeLessThan(100);
  });

  test('should filter false positives in entropy detection', () => {
    const hexString = 'abcdef1234567890abcdef1234567890abcdef12'; // Hex pattern
    const result = detector.detect(hexString);
    const entropyFindings = result.findings.filter(f => f.type === 'HIGH_ENTROPY');
    expect(entropyFindings.length).toBe(0); // Should be filtered out
  });

  test('should detect emails as medium severity', () => {
    const text = 'Contact: user@example.com';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('EMAIL');
    expect(result.findings[0].severity).toBe('MEDIUM');
  });

  test('should detect private keys', () => {
    const text = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('PRIVATE_KEY');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });
});