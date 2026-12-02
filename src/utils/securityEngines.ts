export interface UrlSignalFeature {
  name: string;
  triggered: boolean;
  weight: number;
  detail: string;
}

export type PhishingVerdict = 'High-Risk Phishing' | 'Suspicious' | 'Legitimate';

export type PhishingAnalysisResult =
  | {
      valid: false;
      error: string;
    }
  | {
      valid: true;
      url: string;
      host: string;
      probability: number;
      verdict: PhishingVerdict;
      features: UrlSignalFeature[];
    };

const RISKY_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.zip', '.click', '.work'];
const IMPERSONATED_BRANDS = [
  'paypal',
  'microsoft',
  'amazon',
  'google',
  'apple',
  'hdfc',
  'sbi',
  'icici',
  'netflix',
];

export function analyzePhishingUrl(rawUrl: string): PhishingAnalysisResult {
  let normalized = rawUrl.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = `http://${normalized}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    return { valid: false, error: 'Enter a valid URL (e.g. https://example.com)' };
  }

  const host = parsed.hostname.toLowerCase();
  const full = parsed.href.toLowerCase();
  const features: UrlSignalFeature[] = [];

  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  features.push({
    name: 'IP Address Host',
    triggered: isIp,
    weight: 28,
    detail: isIp ? 'Host uses raw IPv4 instead of domain name' : 'Uses standard domain hostname',
  });

  const noHttps = parsed.protocol !== 'https:';
  features.push({
    name: 'Unencrypted HTTP',
    triggered: noHttps,
    weight: 16,
    detail: noHttps ? 'Missing TLS/HTTPS transport' : 'HTTPS protocol verified',
  });

  const hasAtSymbol = full.includes('@');
  features.push({
    name: '@ Credential Trick',
    triggered: hasAtSymbol,
    weight: 22,
    detail: hasAtSymbol ? 'Contains "@" URL authority obfuscation' : 'No "@" redirect trick',
  });

  const subCount = Math.max(0, host.split('.').length - 2);
  features.push({
    name: 'Excessive Subdomains',
    triggered: subCount >= 3,
    weight: 14,
    detail: `${subCount} subdomain level(s) detected`,
  });

  const riskyTld = RISKY_TLDS.some((tld) => host.endsWith(tld));
  features.push({
    name: 'High-Risk TLD',
    triggered: riskyTld,
    weight: 18,
    detail: riskyTld ? 'Abused free/low-reputation TLD suffix' : 'Standard TLD reputation',
  });

  const hasPunycode = host.includes('xn--');
  features.push({
    name: 'Punycode / Homoglyph',
    triggered: hasPunycode,
    weight: 22,
    detail: hasPunycode ? 'IDN punycode prefix "xn--" detected' : 'Pure ASCII domain',
  });

  const longUrl = full.length > 75;
  features.push({
    name: 'Abnormal URL Length',
    triggered: longUrl,
    weight: 10,
    detail: `${full.length} characters (threshold > 75)`,
  });

  const brandSpoof =
    /paypa1|micros0ft|amaz0n|g00gle|app1e|verify-kyc|login-secure|update-account/i.test(full) ||
    (IMPERSONATED_BRANDS.some((b) => full.includes(b)) &&
      !IMPERSONATED_BRANDS.some((b) => host === `${b}.com` || host.endsWith(`.${b}.com`)));
  features.push({
    name: 'Brand Spoof / Lookalike Pattern',
    triggered: brandSpoof,
    weight: 26,
    detail: brandSpoof
      ? 'Suspicious brand/verification keyword outside official domain'
      : 'No brand impersonation pattern flagged',
  });

  const rawScore = features.reduce((sum, f) => sum + (f.triggered ? f.weight : 0), 0);
  const probability = Math.min(99, Math.max(2, Math.round(rawScore)));
  const verdict: PhishingVerdict =
    probability >= 55 ? 'High-Risk Phishing' : probability >= 25 ? 'Suspicious' : 'Legitimate';

  return {
    valid: true,
    url: parsed.href,
    host,
    probability,
    verdict,
    features,
  };
}
