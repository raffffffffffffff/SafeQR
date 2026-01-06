import { suspiciousTlds } from '@/constants/security';
import { brandFingerprints } from '@/data/brand-fingerprints';
import { blockedDomains, trustedDomains } from '@/data/trusted-domains';
import { openPhishBlocklist } from '@/data/openphish-blocklist';
import type { OfflineFinding } from '@/types/security';

const homoglyphPairs: Record<string, string[]> = {
  o: ['0', '\u043e', '\u03bf'],
  l: ['1', 'I', '|', '\u04cf'],
  a: ['@', '\u0430', '\u03b1'],
  e: ['3', '\u0435', '\u03b5'],
  i: ['1', '!', '\u0456', '\u03b9'],
  c: ['(', '{', '[', '\u0441', '\u03f2'],
  s: ['5', '$', '\u0455'],
  p: ['\u0440', '\u03c1'],
  x: ['\u0445', '\u03c7'],
  y: ['\u0443', '\u03c5'],
  k: ['\u043a', '\u03ba'],
  m: ['\u043c', '\u03bc'],
  t: ['\u0442', '\u03c4'],
  b: ['\u0432', '\u03b2'],
  h: ['\u043d', '\u03b7'],
};

const brandConfusableMap: Record<string, string> = {
  '0': 'o',
  '1': 'l',
  '!': 'l',
  '|': 'l',
  '3': 'e',
  '5': 's',
  '7': 't',
  '8': 'b',
  '@': 'a',
  '$': 's',
  '\u0430': 'a',
  '\u0441': 'c',
  '\u0435': 'e',
  '\u043e': 'o',
  '\u0440': 'p',
  '\u0445': 'x',
  '\u0443': 'y',
  '\u043a': 'k',
  '\u043c': 'm',
  '\u0442': 't',
  '\u0432': 'b',
  '\u043d': 'h',
  '\u0456': 'i',
  '\u04cf': 'l',
  '\u03b1': 'a',
  '\u03b2': 'b',
  '\u03b5': 'e',
  '\u03b9': 'i',
  '\u03bf': 'o',
  '\u03c1': 'p',
  '\u03c4': 't',
  '\u03c7': 'x',
  '\u03c5': 'y',
  '\u03ba': 'k',
  '\u03bc': 'm',
  '\u03b7': 'h',
};

const confusableMap: Record<string, string> = Object.entries(homoglyphPairs).reduce(
  (acc, [plain, list]) => {
    list.forEach((char) => {
      acc[char] = plain;
    });
    return acc;
  },
  {} as Record<string, string>,
);

let dynamicOpenPhishUrls = new Set<string>();
let dynamicOpenPhishHosts = new Set<string>();

const normalizeHostname = (url: string) => {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (error) {
    return url.toLowerCase();
  }
};

const normalizeOpenPhishUrl = (value: string) => {
  try {
    const parsed = new URL(value);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    let path = parsed.pathname || '/';
    if (path.length > 1 && path.endsWith('/')) {
      path = path.slice(0, -1);
    }
    return { host, key: `${host}${path}` };
  } catch (error) {
    return null;
  }
};

const getOpenPhishMatch = (url: string) => {
  const normalized = normalizeOpenPhishUrl(url);
  if (!normalized) return 'none';
  if (dynamicOpenPhishUrls.has(normalized.key)) return 'exact';
  if (dynamicOpenPhishHosts.has(normalized.host)) return 'host';
  return 'none';
};

export const setOpenPhishCache = (entries: string[]) => {
  if (!Array.isArray(entries)) return;
  const urlKeys: string[] = [];
  const hosts: string[] = [];
  entries.forEach((entry) => {
    const normalized = normalizeOpenPhishUrl(entry);
    if (normalized) {
      urlKeys.push(normalized.key);
      hosts.push(normalized.host);
    }
  });
  dynamicOpenPhishUrls = new Set(urlKeys);
  dynamicOpenPhishHosts = new Set(hosts);
};

const multiPartTlds = new Set([
  'co.uk',
  'com.au',
  'com.br',
  'com.ar',
  'com.py',
  'com.mx',
  'com.tr',
  'com.ua',
  'com.kz',
  'com.cn',
  'com.hk',
  'com.sg',
  'co.jp',
  'co.kr',
  'co.in',
  'co.id',
  'co.za',
  'com.sa',
  'com.my',
  'com.ph',
  'com.vn',
  'com.tw',
  'com.pe',
  'com.co',
]);

const getRegistrableInfo = (hostname: string) => {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length <= 1) {
    return { registrable: hostname, baseLabel: hostname };
  }
  const lastTwo = parts.slice(-2).join('.');
  const registrableParts = multiPartTlds.has(lastTwo) && parts.length >= 3 ? 3 : 2;
  const labelIndex = parts.length - registrableParts;
  const registrable = parts.slice(-registrableParts).join('.');
  const baseLabel = parts[labelIndex] ?? registrable;
  return { registrable, baseLabel };
};

const containsNonAscii = (value: string) => /[^\u0000-\u007f]/.test(value);
const hasCyrillic = (value: string) => /[а-яё]/i.test(value);
const hasLatin = (value: string) => /[a-z]/i.test(value);
const hasGreek = (value: string) => /[\u0370-\u03ff]/i.test(value);
const isIp = (hostname: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);

const buildSkeleton = (value: string) =>
  value
    .split('')
    .map((ch) => confusableMap[ch] ?? ch)
    .join('');

const buildBrandSkeleton = (value: string) =>
  value
    .toLowerCase()
    .split('')
    .map((ch) => brandConfusableMap[ch] ?? ch)
    .join('');

const levenshteinDistance = (a: string, b: string, maxDistance = 2) => {
  if (Math.abs(a.length - b.length) > maxDistance) return maxDistance + 1;
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i += 1) dp[i][0] = i;
  for (let j = 0; j <= b.length; j += 1) dp[0][j] = j;
  for (let i = 1; i <= a.length; i += 1) {
    let rowMin = dp[i][0];
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      rowMin = Math.min(rowMin, dp[i][j]);
    }
    if (rowMin > maxDistance) return maxDistance + 1;
  }
  return dp[a.length][b.length];
};

const shannonEntropy = (value: string) => {
  const freq: Record<string, number> = {};
  for (const ch of value) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  const len = value.length || 1;
  return Object.values(freq).reduce((acc, count) => {
    const p = count / len;
    return acc - p * Math.log2(p);
  }, 0);
};

const countQueryParams = (url: string) => {
  try {
    return Array.from(new URL(url).searchParams.entries()).length;
  } catch (error) {
    return 0;
  }
};

const lexicalKeywords = ['login', 'secure', 'verify', 'update', 'payment', 'confirm', 'account'];

const containsBrandMismatch = (hostname: string, registrable: string, path: string) => {
  const findings: OfflineFinding[] = [];
  const lowerHost = hostname.toLowerCase();
  const lowerPath = path.toLowerCase();

  Object.entries(brandFingerprints).forEach(([brandKey, meta]) => {
    const hintMatch =
      lowerHost.includes(brandKey) ||
      meta.aliases.some((alias) => lowerHost.includes(alias) || lowerPath.includes(alias));
    if (hintMatch && registrable !== meta.primary) {
      findings.push({
        kind: 'brand',
        detail: `Упоминание бренда "${brandKey}" при домене ${registrable}`,
        score: 30,
      });
    }
  });
  return findings;
};

const detectBrandSpoof = (hostname: string, registrable: string, baseLabel: string) => {
  const findings: OfflineFinding[] = [];
  if (!baseLabel || baseLabel.length < 4) return findings;
  if (trustedDomains.includes(registrable)) return findings;

  const normalizedBase = buildBrandSkeleton(baseLabel);
  Object.entries(brandFingerprints).forEach(([brandKey, meta]) => {
    const { registrable: brandRegistrable, baseLabel: brandLabel } = getRegistrableInfo(
      meta.primary.toLowerCase(),
    );
    if (!brandLabel || brandLabel.length < 4) return;
    if (registrable === brandRegistrable) return;

    const normalizedBrand = buildBrandSkeleton(brandLabel);
    const distance = levenshteinDistance(normalizedBase, normalizedBrand, 1);
    const looksLike = normalizedBase === normalizedBrand || distance <= 1;

    if (looksLike) {
      findings.push({
        kind: 'brand',
        detail: `Похоже на бренд "${brandKey}" (возможная подмена ${baseLabel} → ${brandLabel})`,
        score: 30,
      });
    }
  });

  return findings;
};

export const runOfflineHeuristics = (url: string): OfflineFinding[] => {
  const findings: OfflineFinding[] = [];
  const hostname = normalizeHostname(url);
  const { registrable, baseLabel } = getRegistrableInfo(hostname);

  const openPhishMatch = getOpenPhishMatch(url);
  if (openPhishMatch === 'exact') {
    findings.push({
      kind: 'blocklist',
      detail: 'Сайт найден в локальной базе данных опасных сайтов',
      score: 100,
    });
  }
  if (openPhishMatch === 'host') {
    findings.push({
      kind: 'blocklist',
      detail: 'Сайт найден в локальной базе данных опасных сайтов',
      score: 100,
    });
  }

  if (blockedDomains.includes(registrable) || openPhishBlocklist.includes(registrable)) {
    findings.push({
      kind: 'blocklist',
      detail: 'Сайт найден в локальной базе данных опасных сайтов',
      score: 100,
    });
  }

  if (trustedDomains.includes(registrable)) {
    findings.push({
      kind: 'whitelist',
      detail: 'Домен найден в локальном списке доверенных',
      score: -20,
    });
  }

  const tld = registrable.split('.').pop();
  if (tld && suspiciousTlds.includes(tld) && !trustedDomains.includes(registrable)) {
    findings.push({
      kind: 'suspiciousTld',
      detail: `Подозрительная зона .${tld}`,
      score: 15,
    });
  }

  if (containsNonAscii(hostname)) {
    findings.push({
      kind: 'homoglyph',
      detail: 'Обнаружены не-ASCII символы в домене',
      score: 20,
    });
  }

  if (
    (hasLatin(hostname) && (hasCyrillic(hostname) || hasGreek(hostname))) ||
    (hasCyrillic(hostname) && hasGreek(hostname))
  ) {
    findings.push({
      kind: 'mixedScript',
      detail: 'Смешаны разные алфавиты (латиница/кириллица/греческий)',
      score: 25,
    });
  }

  if (hostname.includes('xn--')) {
    findings.push({
      kind: 'punycode',
      detail: 'Punycode (xn--) в домене',
      score: 35,
    });
  }

  const skeleton = buildSkeleton(hostname);
  if (skeleton !== hostname) {
    findings.push({
      kind: 'anomaly',
      detail: `Скелет домена (UTS #39) отличается: ${skeleton}`,
      score: 12,
    });
  }

  const glyphHits = new Set<string>();
  Object.entries(homoglyphPairs).forEach(([plain, lookalikes]) => {
    lookalikes.forEach((glyph) => {
      if (hostname.includes(glyph) && glyphHits.size < 4) {
        glyphHits.add(glyph);
        findings.push({
          kind: 'homoglyph',
          detail: `Омоглиф "${glyph}" вместо "${plain}"`,
          score: 15,
        });
      }
    });
  });

  if (isIp(hostname)) {
    findings.push({
      kind: 'ipAddress',
      detail: 'Используется IP вместо домена',
      score: 35,
    });
  }

  const parts = hostname.split('.').filter(Boolean);
  if (parts.length > 4) {
    findings.push({
      kind: 'subdomain',
      detail: 'Слишком длинная цепочка поддоменов',
      score: 12,
    });
  }

  const lowerUrl = url.toLowerCase();
  if (!trustedDomains.includes(registrable)) {
    lexicalKeywords.forEach((keyword) => {
      if (lowerUrl.includes(keyword)) {
        findings.push({
          kind: 'keyword',
          detail: `Подозрительное слово в URL: "${keyword}"`,
          score: 12,
        });
      }
    });
  }

  const brandFindings = containsBrandMismatch(hostname, registrable, url);
  findings.push(...brandFindings);

  const brandSpoofFindings = detectBrandSpoof(hostname, registrable, baseLabel);
  findings.push(...brandSpoofFindings);

  if (url.length > 120) {
    findings.push({
      kind: 'length',
      detail: 'Очень длинный URL (>120 символов)',
      score: 8,
    });
  }

  const paramsCount = countQueryParams(url);
  if (paramsCount > 5) {
    findings.push({
      kind: 'parameters',
      detail: `Много query-параметров (${paramsCount})`,
      score: 6,
    });
  }

  const entropy = shannonEntropy(registrable);
  if (entropy > 4.2) {
    findings.push({
      kind: 'entropy',
      detail: `Высокая энтропия домена (H=${entropy.toFixed(2)})`,
      score: 18,
    });
  }

  return findings;
};
