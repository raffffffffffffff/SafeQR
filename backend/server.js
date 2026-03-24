import { config as loadEnv } from 'dotenv';
import { existsSync } from 'node:fs';
import { readFile, stat, writeFile } from 'node:fs/promises';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';

loadEnv({ path: join(process.cwd(), '.env'), override: true });
loadEnv({ path: join(process.cwd(), '..', '.env'), override: true });

const SAFE_BROWSING_API_KEY = process.env.SAFE_BROWSING_API_KEY || '';
const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY || '';
const PORT = process.env.PORT || 4000;
const CACHE_TTL_MS = 1000 * 60 * 30;
const REDIRECT_LIMIT = 30;
const REQUEST_TIMEOUT_MS = 5000;
const REDIRECT_WALL_MS = 7000;
const ALLOW_PRIVATE_NETWORKS = process.env.ALLOW_PRIVATE_NETWORKS === 'true';
const REQUIRE_CLIENT_TOKEN = process.env.REQUIRE_CLIENT_TOKEN === 'true';
const CLIENT_TOKEN = process.env.CLIENT_TOKEN || '';
const RATE_LIMIT_WINDOW_MS = Number(process.env.RATE_LIMIT_WINDOW_MS) || 1000 * 60;
const RATE_LIMIT_MAX = Number(process.env.RATE_LIMIT_MAX) || 60;
const BASE_DIR = dirname(fileURLToPath(import.meta.url));
const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const OPENPHISH_CACHE_PATH = join(BASE_DIR, 'openphish-cache.txt');
const OPENPHISH_REFRESH_MS = Number(process.env.OPENPHISH_REFRESH_MS) || 1000 * 60 * 60;
const OPENPHISH_REQUEST_TIMEOUT_MS = Number(process.env.OPENPHISH_REQUEST_TIMEOUT_MS) || 12000;
const OPENPHISH_REFRESH_RETRIES = Number(process.env.OPENPHISH_REFRESH_RETRIES) || 2;

let openPhishCache = new Set();
let openPhishCacheNormalized = new Set();
let openPhishHostCache = new Set();
let openPhishEntries = [];
let openPhishLastUpdated = 0;
let openPhishUpdating = false;
const hostSafetyCache = new Map();
const rateLimitBuckets = new Map();

const app = express();
app.set('trust proxy', true);
app.use(express.json());
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Client-Token');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  next();
});

const db = new DatabaseSync('proxy-cache.db');
db.exec('CREATE TABLE IF NOT EXISTS cache (url TEXT PRIMARY KEY, payload TEXT, checkedAt INTEGER)');

console.log(
  `SafeQR proxy config: SafeBrowsing key ${SAFE_BROWSING_API_KEY ? 'present' : 'missing'}, VT key ${VIRUSTOTAL_API_KEY ? 'present' : 'missing'}, cache TTL ${CACHE_TTL_MS / 60000}m`,
);

const getRateLimitKey = (req) => {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.ip || req.socket?.remoteAddress || 'unknown';
};

const authAndRateLimit = (req, res, next) => {
  if (REQUIRE_CLIENT_TOKEN) {
    if (!CLIENT_TOKEN) {
      return res.status(500).json({ error: 'CLIENT_TOKEN is not configured' });
    }
    const token = req.headers['x-client-token'];
    if (token !== CLIENT_TOKEN) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
  }

  const now = Date.now();
  if (rateLimitBuckets.size > 10000) {
    for (const [key, bucket] of rateLimitBuckets.entries()) {
      if (now > bucket.resetAt) {
        rateLimitBuckets.delete(key);
      }
    }
  }

  const rateKey = getRateLimitKey(req);
  const bucket = rateLimitBuckets.get(rateKey);
  if (!bucket || now > bucket.resetAt) {
    rateLimitBuckets.set(rateKey, {
      count: 1,
      resetAt: now + RATE_LIMIT_WINDOW_MS,
    });
    return next();
  }

  if (bucket.count >= RATE_LIMIT_MAX) {
    const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
    res.setHeader('Retry-After', String(retryAfter));
    return res.status(429).json({
      error: 'Too many requests',
      retryAfter,
    });
  }

  bucket.count += 1;
  rateLimitBuckets.set(rateKey, bucket);
  return next();
};

const saveCache = (url, payload) => {
  const stmt = db.prepare(
    'INSERT INTO cache (url, payload, checkedAt) VALUES (?, ?, ?) ON CONFLICT(url) DO UPDATE SET payload=excluded.payload, checkedAt=excluded.checkedAt',
  );
  stmt.run(url, JSON.stringify(payload), Date.now());
};

const readCache = (url) => {
  const stmt = db.prepare('SELECT payload, checkedAt FROM cache WHERE url=?');
  const row = stmt.get(url);
  if (!row) return undefined;
  if (Date.now() - row.checkedAt > CACHE_TTL_MS) return undefined;
  const payload = JSON.parse(row.payload);
  if (!Object.prototype.hasOwnProperty.call(payload, 'redirectLimitHit')) return undefined;
  if (!Object.prototype.hasOwnProperty.call(payload, 'redirectTotal')) return undefined;
  return payload;
};

const withTimeout = async (promise, ms = REQUEST_TIMEOUT_MS) => {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    const result = await promise(controller.signal);
    clearTimeout(timer);
    return result;
  } catch (error) {
    clearTimeout(timer);
    throw error;
  }
};

const parseOpenPhish = (text) =>
  text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

const isOpenPhishStale = () =>
  !openPhishLastUpdated || Date.now() - openPhishLastUpdated > OPENPHISH_REFRESH_MS;

const isPrivateIpv4 = (ip) => {
  const parts = ip.split('.').map((item) => Number(item));
  if (parts.length !== 4 || parts.some((part) => Number.isNaN(part))) return true;
  const [a, b, c] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
};

const isPrivateIpv6 = (ip) => {
  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('fe80') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
  const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIpv4(mapped[1]);
  return false;
};

const isBlockedHostname = (hostname) => {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower === 'ip6-localhost' || lower === 'ip6-loopback') return true;
  if (lower.endsWith('.local')) return true;
  return false;
};

const resolveHostAddresses = async (hostname) => {
  try {
    const records = await lookup(hostname, { all: true });
    return records.map((record) => record.address);
  } catch (error) {
    return [];
  }
};

const isSafeTargetUrl = async (value) => {
  if (ALLOW_PRIVATE_NETWORKS) return true;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const hostname = parsed.hostname.replace(/\.$/, '');
    if (!hostname || isBlockedHostname(hostname)) return false;
    const cached = hostSafetyCache.get(hostname);
    if (cached !== undefined) return cached;
    if (isIP(hostname)) {
      const safe = isIP(hostname) === 4 ? !isPrivateIpv4(hostname) : !isPrivateIpv6(hostname);
      hostSafetyCache.set(hostname, safe);
      return safe;
    }
    const addresses = await resolveHostAddresses(hostname);
    if (!addresses.length) {
      return true;
    }
    const safe = !addresses.some((addr) =>
      isIP(addr) === 4 ? isPrivateIpv4(addr) : isPrivateIpv6(addr),
    );
    hostSafetyCache.set(hostname, safe);
    return safe;
  } catch (error) {
    return false;
  }
};

const normalizeOpenPhishEntry = (entry) => {
  try {
    const parsed = new URL(entry);
    const host = parsed.hostname.toLowerCase();
    let path = parsed.pathname || '/';
    if (path.length > 1 && path.endsWith('/')) {
      path = path.slice(0, -1);
    }
    return { host, key: `${host}${path}` };
  } catch (error) {
    return null;
  }
};

const buildOpenPhishCaches = (entries) => {
  const normalized = [];
  const hosts = [];
  entries.forEach((entry) => {
    const normalizedEntry = normalizeOpenPhishEntry(entry);
    if (normalizedEntry) {
      normalized.push(normalizedEntry.key);
      hosts.push(normalizedEntry.host);
    }
  });
  openPhishEntries = entries;
  openPhishCache = new Set(entries);
  openPhishCacheNormalized = new Set(normalized);
  openPhishHostCache = new Set(hosts);
};

const loadOpenPhishCache = async () => {
  if (!existsSync(OPENPHISH_CACHE_PATH)) return;
  try {
    const [raw, stats] = await Promise.all([
      readFile(OPENPHISH_CACHE_PATH, 'utf8'),
      stat(OPENPHISH_CACHE_PATH),
    ]);
    const entries = parseOpenPhish(raw);
    buildOpenPhishCaches(entries);
    openPhishLastUpdated = stats.mtimeMs;
    console.log(`OpenPhish cache loaded: ${openPhishCache.size} entries`);
    if (isOpenPhishStale()) {
      refreshOpenPhishCache();
    }
  } catch (error) {
    console.warn(`OpenPhish cache load failed: ${error.message}`);
  }
};

const refreshOpenPhishCache = async () => {
  if (openPhishUpdating) return;
  openPhishUpdating = true;
  try {
    let lastError = null;
    for (let attempt = 1; attempt <= OPENPHISH_REFRESH_RETRIES; attempt += 1) {
      try {
        const response = await withTimeout(
          (signal) => fetch(OPENPHISH_FEED_URL, { method: 'GET', signal }),
          OPENPHISH_REQUEST_TIMEOUT_MS,
        );
        if (!response.ok) throw new Error(`OpenPhish feed unavailable: ${response.status}`);
        const text = await response.text();
        const entries = parseOpenPhish(text);
        if (!entries.length) throw new Error('OpenPhish feed empty');
        buildOpenPhishCaches(entries);
        openPhishLastUpdated = Date.now();
        await writeFile(OPENPHISH_CACHE_PATH, `${entries.join('\n')}\n`, 'utf8');
        console.log(`OpenPhish cache updated: ${entries.length} entries`);
        return;
      } catch (error) {
        lastError = error;
        console.warn(`OpenPhish update attempt ${attempt} failed: ${error.message}`);
      }
      if (attempt < OPENPHISH_REFRESH_RETRIES) {
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
    }
    if (lastError) {
      console.warn(`OpenPhish cache update failed: ${lastError.message}`);
    }
  } finally {
    openPhishUpdating = false;
  }
};

const followRedirects = async (inputUrl) => {
  const chain = [];
  let current = inputUrl;
  const started = Date.now();
  let limitHit = false;
  const seen = new Set();

  for (let i = 0; i < REDIRECT_LIMIT; i += 1) {
    if (Date.now() - started > REDIRECT_WALL_MS) {
      limitHit = true;
      break;
    }
    if (seen.has(current)) {
      limitHit = true;
      break;
    }
    if (!(await isSafeTargetUrl(current))) {
      limitHit = true;
      chain.push({ url: current, status: 0 });
      break;
    }
    seen.add(current);

    let response;
    try {
      response = await withTimeout((signal) =>
        fetch(current, { method: 'GET', redirect: 'manual', signal }),
      );
    } catch (error) {
      chain.push({ url: current, status: 0 });
      break;
    }
    chain.push({ url: current, status: response.status });
    const location = response.headers.get('location');
    if (location && response.status >= 300 && response.status < 400) {
      const next = new URL(location, current).toString();
      current = next;
    } else {
      break;
    }
  }

  if (chain.length >= REDIRECT_LIMIT) {
    limitHit = true;
  }

  return { chain, limitHit, totalCount: chain.length };
};

const callSafeBrowsing = async (url) => {
  if (!SAFE_BROWSING_API_KEY) {
    return { provider: 'safeBrowsing', verdict: 'error', score: 0, reasons: ['API key missing'] };
  }
  try {
    const entries = new Set();
    entries.add(url);
    try {
      const u = new URL(url);
      entries.add(u.toString());
      entries.add(`${u.origin}${u.pathname.endsWith('/') ? u.pathname : `${u.pathname}/`}${u.search}`);
      if (u.protocol === 'http:') {
        entries.add(`https://${u.host}${u.pathname}${u.search}`);
      } else if (u.protocol === 'https:') {
        entries.add(`http://${u.host}${u.pathname}${u.search}`);
      }
    } catch (e) {
    }

    const body = {
      client: { clientId: 'safeqr', clientVersion: '1.0' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: Array.from(entries).map((entry) => ({ url: entry })),
      },
    };
    const response = await withTimeout((signal) =>
      fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${SAFE_BROWSING_API_KEY}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal,
      }),
    );
    if (!response.ok) {
      const text = await response.text();
      throw new Error(`Safe Browsing request failed: ${response.status} ${text}`);
    }
    const data = await response.json();
    const hit = Array.isArray(data?.matches) && data.matches.length > 0;
    return {
      provider: 'safeBrowsing',
      verdict: hit ? 'malicious' : 'clean',
      score: hit ? 100 : 0,
      reasons: hit ? ['Safe Browsing match'] : ['Google Safe Browsing не обнаружил угроз'],
      details: hit ? { matches: data.matches } : undefined,
    };
  } catch (error) {
    return { provider: 'safeBrowsing', verdict: 'error', score: 0, reasons: [error.message] };
  }
};

const callVirusTotal = async (url) => {
  if (!VIRUSTOTAL_API_KEY) {
    return { provider: 'virusTotal', verdict: 'error', score: 0, reasons: ['API key missing'] };
  }
  try {
    const submitResponse = await withTimeout((signal) =>
      fetch('https://www.virustotal.com/api/v3/urls', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'x-apikey': VIRUSTOTAL_API_KEY,
        },
        body: `url=${encodeURIComponent(url)}`,
        signal,
      }),
    );
    if (!submitResponse.ok) throw new Error('VirusTotal submit failed');
    const submitPayload = await submitResponse.json();
    const analysisId = submitPayload?.data?.id;
    if (!analysisId) throw new Error('VirusTotal analysis id missing');

    const analysisResponse = await withTimeout((signal) =>
      fetch(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, {
        headers: { 'x-apikey': VIRUSTOTAL_API_KEY },
        signal,
      }),
    );
    if (!analysisResponse.ok) throw new Error('VirusTotal analysis failed');
    const analysisPayload = await analysisResponse.json();
    const attributes = analysisPayload?.data?.attributes ?? {};
    let stats = attributes.stats ?? {};
    let results = attributes.results ?? {};

    if (attributes.status !== 'completed' || !Object.keys(results).length) {
      const urlId = Buffer.from(url).toString('base64').replace(/=+$/g, '');
      const urlResponse = await withTimeout((signal) =>
        fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
          headers: { 'x-apikey': VIRUSTOTAL_API_KEY },
          signal,
        }),
      );
      if (urlResponse.ok) {
        const urlPayload = await urlResponse.json();
        const urlAttributes = urlPayload?.data?.attributes ?? {};
        stats = urlAttributes.last_analysis_stats ?? stats;
        results = urlAttributes.last_analysis_results ?? results;
      }
    }
    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const verdict =
      malicious >= 2 || (malicious >= 1 && suspicious >= 1)
        ? 'malicious'
        : malicious === 1 || suspicious > 0
          ? 'suspicious'
          : 'clean';
    const score = Math.min(100, malicious * 25 + suspicious * 10);
    const reasons = [
      `VT: malicious=${malicious}, suspicious=${suspicious}`,
      attributes.status === 'completed' ? 'Analysis completed' : `Analysis status: ${attributes.status ?? 'unknown'}`,
    ];

    const detectedEntries = Object.entries(results).filter(
      ([, value]) => value?.category && value.category !== 'undetected' && value.category !== 'harmless',
    );
    const topFindings = detectedEntries
      .slice(0, 8)
      .map(([engine, value]) => `${engine}: ${value.category}`);
    const compactResults = Object.fromEntries(
      detectedEntries.slice(0, 25).map(([engine, value]) => [
        engine,
        {
          category: value?.category,
          result: value?.result,
          method: value?.method,
          engine_name: value?.engine_name,
        },
      ]),
    );

    return {
      provider: 'virusTotal',
      verdict,
      score,
      reasons: topFindings.length ? [...reasons, ...topFindings] : reasons,
      details: {
        stats,
        results: compactResults,
        detectedCount: detectedEntries.length,
        status: attributes.status,
        url: attributes.url ?? url,
      },
    };
  } catch (error) {
    return { provider: 'virusTotal', verdict: 'error', score: 0, reasons: [error.message] };
  }
};

const checkOpenPhish = async (url) => {
  if (!openPhishCache.size) {
    if (!openPhishUpdating) refreshOpenPhishCache();
    return {
      provider: 'openPhish',
      verdict: 'error',
      score: 0,
      reasons: ['OpenPhish cache not ready'],
      details: { matched: false, source: 'cache', updatedAt: openPhishLastUpdated },
    };
  }
  if (isOpenPhishStale() && !openPhishUpdating) {
    await refreshOpenPhishCache();
  }
  const normalized = url.trim();
  const alt = normalized.endsWith('/') ? normalized.slice(0, -1) : `${normalized}/`;
  let matchType = 'none';
  let match = openPhishCache.has(normalized) || openPhishCache.has(alt);
  if (match) {
    matchType = 'exact';
  }

  if (!match) {
    const normalizedEntry = normalizeOpenPhishEntry(normalized);
    if (normalizedEntry && openPhishCacheNormalized.has(normalizedEntry.key)) {
      match = true;
      matchType = 'normalized';
    } else if (normalizedEntry && openPhishHostCache.has(normalizedEntry.host)) {
      matchType = 'host';
    }
  }

  if (matchType === 'host') {
    return {
      provider: 'openPhish',
      verdict: 'malicious',
      score: 100,
      reasons: ['Сайт обнаружен в базе данных OpenPhish'],
      details: { matched: false, source: 'cache', updatedAt: openPhishLastUpdated, matchType },
    };
  }

  return {
    provider: 'openPhish',
    verdict: match ? 'malicious' : 'clean',
    score: match ? 100 : 0,
    reasons: match ? ['Сайт обнаружен в базе данных OpenPhish'] : ['Нет совпадений в OpenPhish'],
    details: { matched: match, source: 'cache', updatedAt: openPhishLastUpdated, matchType },
  };
};

const defaultConfig = { safeBrowsing: true, virusTotal: true, openPhish: true, offline: true };

app.get('/health', (req, res) => {
  res.json({
    ok: true,
    openPhishReady: openPhishEntries.length > 0,
    openPhishUpdatedAt: openPhishLastUpdated,
  });
});

app.post('/scan', authAndRateLimit, async (req, res) => {
  const url = req.body?.url;
  const config = { ...defaultConfig, ...(req.body?.config ?? {}) };
  if (!url) return res.status(400).json({ error: 'url is required' });
  if (!(await isSafeTargetUrl(url))) {
    return res.status(403).json({
      error: 'SSRF blocked',
      code: 'SSRF_BLOCKED',
      message: 'Доступ к локальным адресам запрещён',
    });
  }

  const cached = readCache(url);
  if (cached) return res.json(cached);

  try {
    const [redirectInfo, sb, vt, op] = await Promise.all([
      followRedirects(url),
      config.safeBrowsing ? callSafeBrowsing(url) : null,
      config.virusTotal ? callVirusTotal(url) : null,
      config.openPhish ? checkOpenPhish(url) : null,
    ]);

    const payload = {
      providerVerdicts: [sb, vt, op].filter(Boolean),
      redirectChain: redirectInfo.chain,
      redirectLimitHit: redirectInfo.limitHit,
      redirectTotal: redirectInfo.totalCount,
    };
    const hasProviderErrors = payload.providerVerdicts.some((p) => p.verdict === 'error');
    if (!hasProviderErrors) {
      saveCache(url, payload);
    }
    res.json(payload);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/openphish', authAndRateLimit, async (req, res) => {
  if (isOpenPhishStale() && !openPhishUpdating) {
    await refreshOpenPhishCache();
  }
  if (!openPhishEntries.length) {
    return res.status(503).json({
      error: 'OpenPhish cache not ready',
      updatedAt: openPhishLastUpdated,
      entries: [],
    });
  }
  return res.json({
    updatedAt: openPhishLastUpdated,
    entries: openPhishEntries,
  });
});

app.listen(PORT, () => {
  console.log(`Proxy listening on :${PORT}`);
});

loadOpenPhishCache()
  .then(() => refreshOpenPhishCache())
  .catch((error) => {
    console.warn(`OpenPhish init failed: ${error.message}`);
  });

setInterval(() => {
  refreshOpenPhishCache();
}, OPENPHISH_REFRESH_MS);
