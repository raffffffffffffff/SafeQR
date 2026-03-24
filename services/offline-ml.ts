import { suspiciousTlds } from '@/constants/security';
import { brandFingerprints } from '@/data/brand-fingerprints';
import { offlineMlModel } from '@/data/ml/offline-model';

const lexicalKeywords = ['login', 'secure', 'verify', 'update', 'payment', 'confirm', 'account'];
const strongKeywords = [
  'signin',
  'sign-in',
  'sso',
  'auth',
  'verification',
  'pay',
  'billing',
  'invoice',
  'captcha',
  'wallet',
  'support',
  'helpdesk',
  'docusign',
  'docu',
  'clone',
  'reward',
  'prize',
  'bonus',
  'gift',
  'dapp',
  'dapps',
  'rpc',
  'walletconnect',
  'connectwallet',
  'seed',
  'mnemonic',
  'airdrop',
  'freefire',
];

const suspiciousHostingDomains = [
  'vercel.app',
  'netlify.app',
  'github.io',
  'weebly.com',
  'weeblysite.com',
  'wixsite.com',
  'blogspot.com',
  'blogspot.ru',
  'godaddysites.com',
  'webflow.io',
  'framer.app',
  'onrender.com',
  'trycloudflare.com',
  'r2.dev',
  'duckdns.org',
  'hopto.org',
  'serv00.net',
  'ipfs.io',
  'infura-ipfs.io',
  'mybluehost.me',
  'biz.id',
  'webcindario.com',
  'square.site',
  'flow.page',
  'edgeone.dev',
  'zeabur.app',
  'cdn.bubble.io',
  'pages.dev',
];

const shortenerDomains = ['qrco.de', 'is.gd', 'go.ly', 'bit.ly', 'tinyurl.com', 'cutt.ly', 'e.vg'];

const hasLatin = (value: string) => /[a-z]/i.test(value);
const hasCyrillic = (value: string) => /[а-яё]/i.test(value);
const hasGreek = (value: string) => /[\u0370-\u03ff]/i.test(value);
const containsNonAscii = (value: string) => /[^\u0000-\u007f]/.test(value);
const isIp = (hostname: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);

const findMatchingDomain = (hostname: string, list: string[]) =>
  list.find((domain) => hostname === domain || hostname.endsWith(`.${domain}`));

const countQueryParams = (url: URL) => Array.from(url.searchParams.entries()).length;

const shannonEntropy = (value: string) => {
  const freq: Record<string, number> = {};
  for (const char of value) {
    freq[char] = (freq[char] || 0) + 1;
  }
  const length = value.length || 1;
  return Object.values(freq).reduce((acc, count) => {
    const p = count / length;
    return acc - p * Math.log2(p);
  }, 0);
};

const sigmoid = (value: number) => 1 / (1 + Math.exp(-value));

const normalize = (value: number, maxValue: number) => Math.min(1, value / maxValue);

const looksRandomLabel = (label: string) => {
  if (!label || label.length < 10) return false;
  const hasLetters = /[a-z]/i.test(label);
  const hasDigits = /\d/.test(label);
  if (hasLetters && hasDigits) return true;
  const entropy = shannonEntropy(label);
  return entropy > 3.6 && !/[aeiou]/i.test(label);
};

const containsBrandKeyword = (value: string) => {
  const lower = value.toLowerCase();
  for (const [brandKey, meta] of Object.entries(brandFingerprints)) {
    if (lower.includes(brandKey)) return true;
    if (meta.aliases.some((alias) => lower.includes(alias))) return true;
  }
  return false;
};

const extractFeatureVector = (rawUrl: string) => {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (error) {
    parsed = new URL(`https://${rawUrl}`);
  }

  const lowerUrl = parsed.href.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  const hostParts = hostname.split('.').filter(Boolean);
  const tld = hostParts.at(-1) ?? '';
  const digitCount = (hostname.match(/\d/g) ?? []).length;
  const hyphenCount = (hostname.match(/-/g) ?? []).length;
  const hostLen = Math.max(hostname.length, 1);
  const hasMixedScript = (hasLatin(hostname) && (hasCyrillic(hostname) || hasGreek(hostname))) || (hasCyrillic(hostname) && hasGreek(hostname));
  const keywordHits = lexicalKeywords.filter((keyword) => lowerUrl.includes(keyword)).length;
  const strongKeywordHits = strongKeywords.filter((keyword) => lowerUrl.includes(keyword)).length;
  const hasCryptoKeyword =
    lowerUrl.includes('dapp') ||
    lowerUrl.includes('rpc') ||
    lowerUrl.includes('wallet') ||
    lowerUrl.includes('web3') ||
    lowerUrl.includes('seed') ||
    lowerUrl.includes('mnemonic');
  const hasRandomSubdomain = hostParts.slice(0, -2).some((label) => looksRandomLabel(label));
  const deepPathOrToken = parsed.pathname.length > 40 || /\/[a-z0-9]{10,}/i.test(parsed.pathname);
  const pagesDevHost = hostname.endsWith('.pages.dev');
  const isSuspiciousHosting = Boolean(findMatchingDomain(hostname, suspiciousHostingDomains));
  const hasBrandKeyword = containsBrandKeyword(lowerUrl);
  const hasCloneKeyword = lowerUrl.includes('clone');

  return {
    vector: [
    normalize(lowerUrl.length, 320),
    normalize(hostname.length, 120),
    normalize(parsed.pathname.length, 180),
    normalize(countQueryParams(parsed), 12),
    normalize(shannonEntropy(hostname), 5),
    digitCount / hostLen,
    hyphenCount / hostLen,
    normalize(Math.max(0, hostParts.length - 2), 8),
    isIp(hostname) ? 1 : 0,
    hostname.includes('xn--') ? 1 : 0,
    hasMixedScript ? 1 : 0,
    containsNonAscii(hostname) ? 1 : 0,
    tld && suspiciousTlds.includes(tld) ? 1 : 0,
    keywordHits > 0 ? 1 : 0,
    normalize(strongKeywordHits, 5),
    hasBrandKeyword ? 1 : 0,
    isSuspiciousHosting ? 1 : 0,
    findMatchingDomain(hostname, shortenerDomains) ? 1 : 0,
    hasCryptoKeyword ? 1 : 0,
    hasRandomSubdomain ? 1 : 0,
    deepPathOrToken ? 1 : 0,
    pagesDevHost ? 1 : 0,
    ],
    meta: {
      hostname,
      hasCryptoKeyword,
      hasRandomSubdomain,
      pagesDevHost,
      hasStrongKeyword: strongKeywordHits > 0,
      hasSuspiciousTld: Boolean(tld && suspiciousTlds.includes(tld)),
      isSuspiciousHosting,
      hasBrandKeyword,
      hasCloneKeyword,
    },
  };
};

export type OfflineMlPrediction = {
  probability: number;
  modelVersion: string;
  reasons: string[];
};

const featureReasonMap: Record<string, string> = {
  hasIp: 'В ссылке используется IP-адрес вместо домена',
  hasPunycode: 'В домене используется Punycode (xn--)',
  hasMixedScript: 'В домене смешаны разные алфавиты',
  hasSuspiciousTld: 'Используется подозрительная доменная зона',
  hasKeyword: 'В URL есть типичные фишинговые слова',
  hasStrongKeyword: 'В URL есть сильные маркеры приманки (auth/pay/seed и т.д.)',
  hasBrandKeyword: 'В URL есть упоминание бренда',
  isSuspiciousHosting: 'Сайт размещен на публичном хостинге из риск-группы',
  isShortener: 'Используется сокращатель ссылок',
  hasCryptoKeyword: 'Обнаружены web3/crypto маркеры (dapp/rpc/wallet/seed)',
  hasRandomSubdomain: 'Поддомен выглядит случайным или сгенерированным',
  hasDeepPathToken: 'Путь URL похож на токенизированный фишинговый путь',
  isPagesDevHost: 'Сайт размещен на pages.dev (часто используется для фишинга)',
};

export const predictOfflineMlRisk = (url: string): OfflineMlPrediction => {
  const features = extractFeatureVector(url);
  const dot = features.vector.reduce((acc, value, index) => acc + value * (offlineMlModel.weights[index] ?? 0), 0);
  const contributions = features.vector.map((value, index) => value * (offlineMlModel.weights[index] ?? 0));
  let probability = sigmoid(dot + offlineMlModel.bias);
  const reasons = new Set<string>();

  contributions
    .map((value, index) => ({ value, name: offlineMlModel.featureNames[index] ?? '' }))
    .filter((item) => item.name && item.value > 0.08)
    .sort((left, right) => right.value - left.value)
    .slice(0, 4)
    .forEach((item) => {
      const readable = featureReasonMap[item.name];
      if (readable) reasons.add(readable);
    });

  if (features.meta.pagesDevHost && (features.meta.hasCryptoKeyword || features.meta.hasStrongKeyword)) {
    probability = Math.max(probability, 0.86);
    reasons.add('Комбинация pages.dev и приманочных ключевых слов');
  }
  if (features.meta.pagesDevHost) {
    probability = Math.max(probability, 0.58);
    reasons.add('Домен размещен на pages.dev');
  }
  if (features.meta.hasRandomSubdomain && (features.meta.hasStrongKeyword || features.meta.hasCryptoKeyword)) {
    probability = Math.max(probability, 0.84);
    reasons.add('Случайный поддомен + приманочные слова');
  }
  if (features.meta.hasSuspiciousTld && (features.meta.hasStrongKeyword || features.meta.hasCryptoKeyword)) {
    probability = Math.max(probability, 0.8);
    reasons.add('Подозрительный TLD + приманочные слова');
  }
  if (features.meta.hostname.endsWith('.sbs')) {
    probability = Math.max(probability, 0.78);
    reasons.add('Доменная зона .sbs повышенного риска');
  }
  if (features.meta.isSuspiciousHosting && features.meta.hasBrandKeyword) {
    probability = Math.max(probability, 0.68);
    reasons.add('Упоминание известного бренда на публичном хостинге');
  }
  if (features.meta.isSuspiciousHosting && features.meta.hasBrandKeyword && features.meta.hasStrongKeyword) {
    probability = Math.max(probability, 0.84);
    reasons.add('Комбинация бренда и приманочных слов на публичном хостинге');
  }
  if (features.meta.hostname.endsWith('.github.io') && features.meta.hasBrandKeyword && features.meta.hasCloneKeyword) {
    probability = Math.max(probability, 0.9);
    reasons.add('Клон бренда на GitHub Pages');
  }

  return {
    probability,
    modelVersion: offlineMlModel.version,
    reasons: Array.from(reasons).slice(0, 5),
  };
};

export const offlineMlThresholds = offlineMlModel.thresholds;
