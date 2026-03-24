import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const URLHAUS_FEED_URL = 'https://urlhaus.abuse.ch/downloads/text/';
const UMBRELLA_TOP_1M_URL = 'https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip';
const MODEL_OUTPUT_PATH = join(process.cwd(), 'data', 'ml', 'offline-model.ts');
const SUMMARY_OUTPUT_PATH = join(process.cwd(), 'data', 'ml', 'offline-model-summary.json');

const MALICIOUS_LIMIT = Number(process.env.ML_MALICIOUS_LIMIT || 15000);
const BENIGN_LIMIT = Number(process.env.ML_BENIGN_LIMIT || 15000);
const EPOCHS = Number(process.env.ML_EPOCHS || 260);
const LEARNING_RATE = Number(process.env.ML_LR || 0.25);
const L2 = Number(process.env.ML_L2 || 0.001);
const suspiciousTlds = new Set([
  'zip'11,
  'mov',
  'click',
  'link',
  'top',
  'xyz',
  'gq',
  'tk',
  'cf',
  'ml',
  'icu',
  'sbs',
  'vip',
  'cc',
]);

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

const brandKeywords = [
  'apple',
  'google',
  'microsoft',
  'paypal',
  'roblox',
  'steam',
  'discord',
  'telegram',
  'yandex',
  'sber',
  'tbank',
  'tinkoff',
  'vk',
  'amazon',
  'netflix',
  'instagram',
  'facebook',
  'meta',
  'whatsapp',
  'tmobile',
  't-mobile',
  'coinbase',
  'docusign',
  'airbnb',
  'shopee',
  'trezor',
  'kucoin',
  'uphold',
  'robinhood',
];

const featureNames = [
  'urlLengthNorm',
  'hostLengthNorm',
  'pathLengthNorm',
  'queryParamsNorm',
  'entropyNorm',
  'digitRatio',
  'hyphenRatio',
  'subdomainNorm',
  'hasIp',
  'hasPunycode',
  'hasMixedScript',
  'hasNonAscii',
  'hasSuspiciousTld',
  'hasKeyword',
  'hasStrongKeyword',
  'hasBrandKeyword',
  'isSuspiciousHosting',
  'isShortener',
  'hasCryptoKeyword',
  'hasRandomSubdomain',
  'hasDeepPathToken',
  'isPagesDevHost',
];

const normalize = (value, maxValue) => Math.min(1, value / maxValue);
const hasLatin = (value) => /[a-z]/i.test(value);
const hasCyrillic = (value) => /[а-яё]/i.test(value);
const hasGreek = (value) => /[\u0370-\u03ff]/i.test(value);
const containsNonAscii = (value) => /[^\u0000-\u007f]/.test(value);
const isIp = (hostname) => /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);

const looksRandomLabel = (label) => {
  if (!label || label.length < 10) return false;
  const hasLetters = /[a-z]/i.test(label);
  const hasDigits = /\d/.test(label);
  if (hasLetters && hasDigits) return true;
  const entropy = shannonEntropy(label);
  return entropy > 3.6 && !/[aeiou]/i.test(label);
};

const shannonEntropy = (value) => {
  const freq = {};
  for (const char of value) {
    freq[char] = (freq[char] || 0) + 1;
  }
  const length = value.length || 1;
  return Object.values(freq).reduce((acc, count) => {
    const p = count / length;
    return acc - p * Math.log2(p);
  }, 0);
};

const findMatchingDomain = (hostname, list) => list.find((domain) => hostname === domain || hostname.endsWith(`.${domain}`));

const safeUrl = (value) => {
  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.href;
  } catch (error) {
    try {
      const parsed = new URL(`https://${value.trim()}`);
      return parsed.href;
    } catch (innerError) {
      return null;
    }
  }
};

const sampleInPlace = (list, size) => {
  if (list.length <= size) return list;
  for (let i = list.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    [list[i], list[j]] = [list[j], list[i]];
  }
  return list.slice(0, size);
};

const sigmoid = (value) => 1 / (1 + Math.exp(-value));

const extractFeatures = (urlString) => {
  const parsed = new URL(urlString);
  const lowerUrl = parsed.href.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  const hostParts = hostname.split('.').filter(Boolean);
  const tld = hostParts.at(-1) || '';
  const hostLen = Math.max(hostname.length, 1);
  const digitCount = (hostname.match(/\d/g) || []).length;
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const queryParams = Array.from(parsed.searchParams.entries()).length;
  const hasMixedScript = (hasLatin(hostname) && (hasCyrillic(hostname) || hasGreek(hostname))) || (hasCyrillic(hostname) && hasGreek(hostname));
  const keywordHits = lexicalKeywords.filter((keyword) => lowerUrl.includes(keyword)).length;
  const strongKeywordHits = strongKeywords.filter((keyword) => lowerUrl.includes(keyword)).length;
  const hasBrandKeyword = brandKeywords.some((keyword) => lowerUrl.includes(keyword));
  const hasCryptoKeyword =
    lowerUrl.includes('dapp') ||
    lowerUrl.includes('rpc') ||
    lowerUrl.includes('wallet') ||
    lowerUrl.includes('web3') ||
    lowerUrl.includes('seed') ||
    lowerUrl.includes('mnemonic');
  const hasRandomSubdomain = hostParts.slice(0, -2).some((label) => looksRandomLabel(label));
  const hasDeepPathToken = parsed.pathname.length > 40 || /\/[a-z0-9]{10,}/i.test(parsed.pathname);
  const isPagesDevHost = hostname.endsWith('.pages.dev');
  return [
    normalize(lowerUrl.length, 320),
    normalize(hostname.length, 120),
    normalize(parsed.pathname.length, 180),
    normalize(queryParams, 12),
    normalize(shannonEntropy(hostname), 5),
    digitCount / hostLen,
    hyphenCount / hostLen,
    normalize(Math.max(0, hostParts.length - 2), 8),
    isIp(hostname) ? 1 : 0,
    hostname.includes('xn--') ? 1 : 0,
    hasMixedScript ? 1 : 0,
    containsNonAscii(hostname) ? 1 : 0,
    suspiciousTlds.has(tld) ? 1 : 0,
    keywordHits > 0 ? 1 : 0,
    normalize(strongKeywordHits, 5),
    hasBrandKeyword ? 1 : 0,
    findMatchingDomain(hostname, suspiciousHostingDomains) ? 1 : 0,
    findMatchingDomain(hostname, shortenerDomains) ? 1 : 0,
    hasCryptoKeyword ? 1 : 0,
    hasRandomSubdomain ? 1 : 0,
    hasDeepPathToken ? 1 : 0,
    isPagesDevHost ? 1 : 0,
  ];
};

const trainLogisticRegression = (X, y) => {
  const featuresCount = X[0].length;
  const weights = new Array(featuresCount).fill(0);
  let bias = 0;
  const rows = X.length;

  for (let epoch = 0; epoch < EPOCHS; epoch += 1) {
    const dw = new Array(featuresCount).fill(0);
    let db = 0;

    for (let index = 0; index < rows; index += 1) {
      const row = X[index];
      const label = y[index];
      let z = bias;
      for (let featureIndex = 0; featureIndex < featuresCount; featureIndex += 1) {
        z += weights[featureIndex] * row[featureIndex];
      }
      const prediction = sigmoid(z);
      const diff = prediction - label;
      db += diff;
      for (let featureIndex = 0; featureIndex < featuresCount; featureIndex += 1) {
        dw[featureIndex] += diff * row[featureIndex];
      }
    }

    for (let featureIndex = 0; featureIndex < featuresCount; featureIndex += 1) {
      const gradient = dw[featureIndex] / rows + L2 * weights[featureIndex];
      weights[featureIndex] -= LEARNING_RATE * gradient;
    }
    bias -= LEARNING_RATE * (db / rows);
  }

  return { weights, bias };
};

const evaluate = (X, y, weights, bias, threshold = 0.5) => {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  for (let index = 0; index < X.length; index += 1) {
    const row = X[index];
    let z = bias;
    for (let featureIndex = 0; featureIndex < row.length; featureIndex += 1) {
      z += row[featureIndex] * weights[featureIndex];
    }
    const prediction = sigmoid(z) >= threshold ? 1 : 0;
    const label = y[index];
    if (prediction === 1 && label === 1) tp += 1;
    if (prediction === 0 && label === 0) tn += 1;
    if (prediction === 1 && label === 0) fp += 1;
    if (prediction === 0 && label === 1) fn += 1;
  }
  const precision = tp / Math.max(1, tp + fp);
  const recall = tp / Math.max(1, tp + fn);
  const f1 = (2 * precision * recall) / Math.max(1e-9, precision + recall);
  const accuracy = (tp + tn) / Math.max(1, X.length);
  return { tp, tn, fp, fn, precision, recall, f1, accuracy };
};

const selectThreshold = (X, y, weights, bias, mode) => {
  let best = mode === 'red' ? 0.9 : 0.65;
  let bestScore = -1;
  for (let threshold = 0.45; threshold <= 0.98; threshold += 0.01) {
    const metrics = evaluate(X, y, weights, bias, threshold);
    if (mode === 'red') {
      if (metrics.precision >= 0.97 && metrics.recall > bestScore) {
        bestScore = metrics.recall;
        best = Number(threshold.toFixed(2));
      }
    } else if (metrics.f1 > bestScore) {
      bestScore = metrics.f1;
      best = Number(threshold.toFixed(2));
    }
  }
  return best;
};

const renderModelTs = (weights, bias, samples, trainedAt, thresholds) => `export type OfflineMlModel = {
  version: string;
  source: string;
  featureNames: string[];
  weights: number[];
  bias: number;
  thresholds: {
    red: number;
    yellow: number;
    green: number;
  };
  trainedAt: string;
  samples: {
    malicious: number;
    benign: number;
  };
};

export const offlineMlModel: OfflineMlModel = {
  version: 'offline-lr-v1',
  source: 'OpenPhish + URLhaus + Cisco Umbrella Top 1M',
  featureNames: ${JSON.stringify(featureNames, null, 2)},
  weights: ${JSON.stringify(weights.map((item) => Number(item.toFixed(6))))},
  bias: ${Number(bias.toFixed(6))},
  thresholds: {
    red: ${thresholds.red},
    yellow: ${thresholds.yellow},
    green: ${thresholds.green},
  },
  trainedAt: '${trainedAt}',
  samples: {
    malicious: ${samples.malicious},
    benign: ${samples.benign},
  },
};
`;

const loadOpenPhishUrls = async () => {
  const response = await fetch(OPENPHISH_FEED_URL);
  if (!response.ok) throw new Error(`OpenPhish fetch failed: ${response.status}`);
  const text = await response.text();
  const items = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((value) => safeUrl(value))
    .filter(Boolean);
  return [...new Set(items)];
};

const loadUrlHausUrls = async () => {
  const response = await fetch(URLHAUS_FEED_URL);
  if (!response.ok) throw new Error(`URLHaus fetch failed: ${response.status}`);
  const text = await response.text();
  const urls = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
    .map((line) => safeUrl(line))
    .filter(Boolean);
  return [...new Set(urls)];
};

const loadUmbrellaDomains = async () => {
  const tempDir = await mkdtemp(join(tmpdir(), 'safeqr-ml-'));
  const zipPath = join(tempDir, 'top-1m.csv.zip');
  try {
    const response = await fetch(UMBRELLA_TOP_1M_URL);
    if (!response.ok) throw new Error(`Umbrella fetch failed: ${response.status}`);
    const arrayBuffer = await response.arrayBuffer();
    await writeFile(zipPath, Buffer.from(arrayBuffer));
    const csv = execFileSync('unzip', ['-p', zipPath], { encoding: 'utf8', maxBuffer: 1024 * 1024 * 220 });
    const domains = csv
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => line.split(',')[1])
      .filter(Boolean)
      .map((domain) => safeUrl(`https://${domain}/`))
      .filter(Boolean);
    return sampleInPlace([...new Set(domains)], BENIGN_LIMIT);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
};

const buildDataset = async () => {
  const [openPhish, urlHaus] = await Promise.all([loadOpenPhishUrls(), loadUrlHausUrls()]);
  const malicious = sampleInPlace([...new Set([...openPhish, ...urlHaus])], MALICIOUS_LIMIT);
  const benign = await loadUmbrellaDomains();
  const maliciousSet = new Set(malicious);
  const benignFiltered = benign.filter((url) => !maliciousSet.has(url));
  const X = [];
  const y = [];

  for (const url of malicious) {
    X.push(extractFeatures(url));
    y.push(1);
  }
  for (const url of benignFiltered.slice(0, BENIGN_LIMIT)) {
    X.push(extractFeatures(url));
    y.push(0);
  }
  return {
    X,
    y,
    samples: {
      malicious: malicious.length,
      benign: Math.min(benignFiltered.length, BENIGN_LIMIT),
    },
  };
};

const shuffleTogether = (X, y) => {
  for (let i = X.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    [X[i], X[j]] = [X[j], X[i]];
    [y[i], y[j]] = [y[j], y[i]];
  }
};

const main = async () => {
  console.log('[ml] downloading datasets...');
  const { X, y, samples } = await buildDataset();
  shuffleTogether(X, y);
  const split = Math.floor(X.length * 0.8);
  const trainX = X.slice(0, split);
  const trainY = y.slice(0, split);
  const testX = X.slice(split);
  const testY = y.slice(split);

  console.log(`[ml] training on ${trainX.length} samples...`);
  const { weights, bias } = trainLogisticRegression(trainX, trainY);
  const yellow = selectThreshold(testX, testY, weights, bias, 'yellow');
  const red = Math.max(selectThreshold(testX, testY, weights, bias, 'red'), yellow + 0.1);
  const thresholds = {
    red: Number(Math.max(0.75, Math.min(0.98, red)).toFixed(2)),
    yellow: Number(Math.max(0.4, Math.min(0.7, yellow)).toFixed(2)),
    green: 0.2,
  };
  const metrics = evaluate(testX, testY, weights, bias, thresholds.yellow);

  const trainedAt = new Date().toISOString();
  const modelTs = renderModelTs(weights, bias, samples, trainedAt, thresholds);
  await writeFile(MODEL_OUTPUT_PATH, modelTs, 'utf8');
  await writeFile(
    SUMMARY_OUTPUT_PATH,
    JSON.stringify(
      {
        trainedAt,
        samples,
        thresholds,
        metricsAtYellowThreshold: metrics,
      },
      null,
      2,
    ),
    'utf8',
  );

  console.log('[ml] model updated:', MODEL_OUTPUT_PATH);
  console.log('[ml] summary:', SUMMARY_OUTPUT_PATH);
};

main().catch((error) => {
  console.error('[ml] training failed:', error);
  process.exit(1);
});
