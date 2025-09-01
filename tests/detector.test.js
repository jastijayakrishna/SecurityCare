// Unit tests for SensitiveDataDetector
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

  // 1. Email with plus sign (should detect)
  test('detects email with plus sign', () => {
    const result = detector.detect('Contact us at user+tag@example.com');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('EMAIL');
    expect(result.findings[0].value).toBe('u***g@e***om');
  });

  // 2. Real OpenAI key (should detect)
  test('detects OpenAI API key', () => {
    const result = detector.detect('sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('OPENAI_KEY');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  // 3. AWS AKIA + secret pair
  test('detects AWS key pair', () => {
    const result = detector.detect('AKIA1234567890ABCDEF and secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY');
    const findings = result.findings;
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.some(f => f.type === 'API_KEY' && f.subtype === 'aws')).toBe(true);
    expect(findings.some(f => f.type === 'API_KEY' && f.subtype === 'awsSecret')).toBe(true);
  });

  // 4. PEM private key
  test('detects PEM private key', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8yd\n-----END RSA PRIVATE KEY-----';
    const result = detector.detect(pem);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('PRIVATE_KEY');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  // 5. Valid credit card with Luhn
  test('detects valid credit card', () => {
    const result = detector.detect('My card is 4111-1111-1111-1111');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('CREDIT_CARD');
    expect(result.findings[0].subtype).toBe('visa');
  });

  // 6. Valid JWT
  test('detects valid JWT', () => {
    // Simple valid JWT with proper structure
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const result = detector.detect(jwt);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('JWT');
    expect(result.findings[0].severity).toBe('HIGH');
  });

  // 7. Valid SSN
  test('detects valid SSN', () => {
    const result = detector.detect('SSN: 123-45-6789');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('SSN');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  // 8. GitHub token
  test('detects GitHub token', () => {
    const result = detector.detect('ghp_1234567890abcdefghijklmnopqrstuvwxyz');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('GITHUB_TOKEN');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  // 9. Random base64 WITHOUT context (should NOT be CRITICAL)
  test('does not flag random base64 without context', () => {
    const result = detector.detect('Here is some random data: SGVsbG8gV29ybGQgdGhpcyBpcyBqdXN0IHRlc3Q=');
    const criticalFindings = result.findings.filter(f => f.severity === 'CRITICAL');
    expect(criticalFindings).toHaveLength(0);
  });

  // 10. UUID alone (should NOT trigger)
  test('does not flag UUID without context', () => {
    const result = detector.detect('Request ID: 123e4567-e89b-12d3-a456-426614174000');
    const guidFindings = result.findings.filter(f => f.type === 'GUID_IN_SECRET_CONTEXT');
    expect(guidFindings).toHaveLength(0);
  });

  // 11. Long numeric order ID failing Luhn (should NOT detect as CC)
  test('does not detect non-Luhn numbers as credit cards', () => {
    const result = detector.detect('Order ID: 1234567890123456');
    const ccFindings = result.findings.filter(f => f.type === 'CREDIT_CARD');
    expect(ccFindings).toHaveLength(0);
  });

  // 12. URL-encoded secret detection
  test('detects URL-encoded sensitive data', () => {
    const encoded = 'password=sk%2D1234567890abcdefghijklmnopqrstuvwxyz123456789012';
    const result = detector.detect(encoded);
    expect(result.findings.length).toBeGreaterThan(0);
    // Should detect either the encoded form or decode and find the OpenAI key
    const hasEncodedOrDecoded = result.findings.some(f => 
      f.type === 'ENCODED_SENSITIVE_DATA' || f.type === 'OPENAI_KEY'
    );
    expect(hasEncodedOrDecoded).toBe(true);
  });

  // 13. Base64 blob containing sensitive data
  test('detects base64 encoded sensitive data', () => {
    // Base64 of "sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012"
    const encoded = 'c2stMTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MTIzNDU2Nzg5MDEy';
    const result = detector.detect(`token: ${encoded}`);
    expect(result.findings.length).toBeGreaterThan(0);
    const hasEncoded = result.findings.some(f => f.type === 'ENCODED_SENSITIVE_DATA');
    expect(hasEncoded).toBe(true);
  });

  // 14. Valid IBAN
  test('detects valid IBAN', () => {
    const result = detector.detect('IBAN: DE89370400440532013000');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('IBAN');
    expect(result.findings[0].severity).toBe('HIGH');
  });

  // 15. Invalid IBAN (should not detect)
  test('does not detect invalid IBAN', () => {
    const result = detector.detect('IBAN: DE89370400440532013001'); // Invalid checksum
    const ibanFindings = result.findings.filter(f => f.type === 'IBAN');
    expect(ibanFindings).toHaveLength(0);
  });

  // 16. Valid US routing number
  test('detects valid routing number', () => {
    const result = detector.detect('routing: 021000021');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('ROUTING_NUMBER');
    expect(result.findings[0].severity).toBe('HIGH');
  });

  // 17. Invalid routing number (should not detect)
  test('does not detect invalid routing number', () => {
    const result = detector.detect('routing: 021000022'); // Invalid checksum
    const routingFindings = result.findings.filter(f => f.type === 'ROUTING_NUMBER');
    expect(routingFindings).toHaveLength(0);
  });

  // 18. Phone with context (should be HIGH severity)
  test('detects phone with context as high severity', () => {
    const result = detector.detect('Please call me at 555-123-4567');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('PHONE');
    expect(result.findings[0].severity).toBe('HIGH');
  });

  // 19. Phone without context (should be MEDIUM severity)
  test('detects phone without context as medium severity', () => {
    const result = detector.detect('The number is 555-123-4567 for reference');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('PHONE');
    expect(result.findings[0].severity).toBe('MEDIUM');
  });

  // 20. Unicode confusables and zero-width characters
  test('normalizes unicode confusables', () => {
    // Using zero-width characters to try to hide sensitive data
    const hiddenSSN = '123\u200B-\u200C45\u200D-6789'; 
    const result = detector.detect(`SSN: ${hiddenSSN}`);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].type).toBe('SSN');
  });

  // 21. High entropy with strong prefix (should be HIGH)
  test('flags high entropy with strong prefix as high severity', () => {
    const result = detector.detect('sk_test_fakekeyforcodeanalysistesting123456');
    expect(result.findings.length).toBeGreaterThan(0);
    const entropyFindings = result.findings.filter(f => f.type === 'HIGH_ENTROPY');
    if (entropyFindings.length > 0) {
      expect(entropyFindings[0].severity).toBe('HIGH');
    }
  });

  // 22. Deduplication test
  test('deduplicates identical findings', () => {
    const result = detector.detect('sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012 and sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012');
    const openaiFindings = result.findings.filter(f => f.type === 'OPENAI_KEY');
    expect(openaiFindings).toHaveLength(1); // Should be deduplicated
  });

  // 23. Policy engine blocks on CRITICAL
  test('policy engine blocks on critical findings', () => {
    const result = detector.detect('sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012');
    expect(result.blocked).toBe(true);
  });

  // 24. Policy engine allows non-critical
  test('policy engine allows non-critical findings', () => {
    const result = detector.detect('Contact us at user@example.com');
    expect(result.blocked).toBe(false);
  });

  // 25. Performance limits
  test('respects performance limits', () => {
    const start = performance.now();
    const longText = 'sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012 '.repeat(1000);
    const result = detector.detect(longText);
    const elapsed = performance.now() - start;
    
    // Should complete within reasonable time despite large input
    expect(elapsed).toBeLessThan(200); // 200ms max
    expect(result.findings.length).toBeLessThanOrEqual(detector.maxTotalMatches);
  });

  // Test masking
  describe('Value masking', () => {
    test('masks emails properly', () => {
      const result = detector.detect('user@example.com');
      expect(result.findings[0].value).toBe('u***r@e***om');
    });

    test('masks API keys with prefixes', () => {
      const result = detector.detect('sk-1234567890abcdefghijklmnopqrstuvwxyz123456789012');
      expect(result.findings[0].value).toBe('sk-***9012');
    });

    test('masks short values completely', () => {
      const result = detector.detect('secret: abcd1234');
      // If detected as high entropy, should be masked
      const masked = detector.maskValue('abcd1234');
      expect(masked).toBe('********');
    });
  });

  // Original test cases for compatibility
  test('should detect AWS keys', () => {
    const text = 'My key is AKIA1234567890ABCDEF';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('API_KEY');
    expect(result.findings[0].subtype).toBe('aws');
    expect(result.findings[0].severity).toBe('HIGH');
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

  test('should detect database URLs', () => {
    const text = 'DB: mongodb://user:pass@cluster.mongodb.net/mydb';
    const result = detector.detect(text);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].type).toBe('DB_URL');
    expect(result.findings[0].severity).toBe('CRITICAL');
  });

  test('should handle large payloads within time budget', () => {
    const largeText = 'safe text '.repeat(10000); // ~100KB
    const result = detector.detect(largeText);
    expect(result.elapsed).toBeLessThan(100); // Within budget
  });
});