import AsyncStorage from '@react-native-async-storage/async-storage';
import { Platform } from 'react-native';

import { defaultProviderConfig } from '@/constants/security';
import { sandboxRedirectSamples } from '@/data/trusted-domains';
import { predictOfflineMlRisk } from '@/services/offline-ml';
import { runOfflineHeuristics, setOpenPhishCache } from '@/services/offline-heuristics';
import type {
  CachedAssessment,
  ProviderConfig,
  ProviderVerdict,
  RiskAssessment,
  RiskFlag,
  ScanRecord,
} from '@/types/security';

const cache = new Map<string, CachedAssessment>();
const STORAGE_PREFIX = 'safeqr-cache:';
const STORAGE_INDEX_KEY = 'safeqr-cache:index';
const OPENPHISH_STORAGE_KEY = 'safeqr-openphish-cache';
const OPENPHISH_CHECK_MS = 1000 * 60 * 10;
const STORAGE_TTL_MS = 1000 * 60 * 30;
const STORAGE_MAX_ENTRIES = 300;
const MEMORY_CACHE_MAX_ENTRIES = 300;
const SSRF_ERROR_MESSAGE = 'Ошибка: доступ к локальным адресам запрещён.';

let openPhishCachedEntries: string[] = [];
let openPhishCachedAt = 0;
let openPhishLoaded = false;
let openPhishRefreshing = false;
let openPhishCheckedAt = 0;

type StorageIndexEntry = {
  key: string;
  cachedAt: number;
};

const clampScore = (value: number) => Math.min(100, Math.max(0, Math.round(value)));

const normalizeUrl = (value: string) => {
  if (!/^https?:\/\//.test(value)) {
    return `https://${value}`;
  }
  return value;
};

const setMemoryCache = (url: string, entry: CachedAssessment) => {
  if (cache.has(url)) {
    cache.delete(url);
  }
  cache.set(url, entry);
  if (cache.size > MEMORY_CACHE_MAX_ENTRIES) {
    const oldest = cache.keys().next().value as string | undefined;
    if (oldest) {
      cache.delete(oldest);
    }
  }
};

const loadStorageIndex = async (): Promise<StorageIndexEntry[]> => {
  try {
    const raw = await AsyncStorage.getItem(STORAGE_INDEX_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is StorageIndexEntry =>
        item && typeof item.key === 'string' && typeof item.cachedAt === 'number',
    );
  } catch (error) {
    return [];
  }
};

const resolveApiBase = () => {
  let apiBase = process.env.EXPO_PUBLIC_API_BASE_URL || 'http://localhost:4000';
  if (apiBase.includes('localhost') && Platform.OS === 'android') {
    apiBase = apiBase.replace('localhost', '10.0.2.2');
  }
  return apiBase;
};

const resolveClientToken = () => (process.env.EXPO_PUBLIC_CLIENT_TOKEN || '').trim();

const fetchWithTimeout = async (url: string, ms = 3000, init?: RequestInit) => {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
};

const applyOpenPhishPayload = async (payload: { entries?: string[]; updatedAt?: number }) => {
  if (!Array.isArray(payload?.entries)) return;
  openPhishCachedEntries = payload.entries.filter((entry) => typeof entry === 'string' && entry.trim());
  openPhishCachedAt =
    typeof payload.updatedAt === 'number' && !Number.isNaN(payload.updatedAt)
      ? payload.updatedAt
      : Date.now();
  openPhishLoaded = true;
  setOpenPhishCache(openPhishCachedEntries);
  try {
    await AsyncStorage.setItem(
      OPENPHISH_STORAGE_KEY,
      JSON.stringify({ updatedAt: openPhishCachedAt, entries: openPhishCachedEntries }),
    );
  } catch (error) {
  }
};

const ensureOpenPhishCache = async (apiBase: string) => {
  if (!openPhishLoaded) {
    try {
      const raw = await AsyncStorage.getItem(OPENPHISH_STORAGE_KEY);
      if (raw) {
        const cached = JSON.parse(raw) as { entries?: string[]; updatedAt?: number };
        if (Array.isArray(cached.entries)) {
          openPhishCachedEntries = cached.entries;
          openPhishCachedAt = cached.updatedAt ?? 0;
          openPhishLoaded = true;
          setOpenPhishCache(openPhishCachedEntries);
        }
      }
    } catch (error) {
    }
  }

  if (!apiBase || openPhishRefreshing) return;
  if (Date.now() - openPhishCheckedAt < OPENPHISH_CHECK_MS) return;

  openPhishRefreshing = true;
  openPhishCheckedAt = Date.now();
  try {
    const clientToken = resolveClientToken();
    const headers: Record<string, string> = {};
    if (clientToken) {
      headers['X-Client-Token'] = clientToken;
    }
    const response = await fetchWithTimeout(
      `${apiBase}/openphish`,
      4000,
      Object.keys(headers).length ? { headers } : undefined,
    );
    if (response.ok) {
      const payload = await response.json();
      const remoteUpdatedAt =
        typeof payload?.updatedAt === 'number' && !Number.isNaN(payload.updatedAt)
          ? payload.updatedAt
          : 0;
      if (!openPhishCachedAt || remoteUpdatedAt > openPhishCachedAt) {
        await applyOpenPhishPayload(payload);
      }
    }
  } catch (error) {
  } finally {
    openPhishRefreshing = false;
  }
};

const summarizeFlag = (flag: RiskFlag, score: number) => {
  if (flag === 'red') return 'Ссылка опасная';
  if (flag === 'yellow') return 'Ссылка может быть опасной';
  return 'Ссылка безопасна';
};

const calculateFlag = (
  providerVerdicts: ProviderVerdict[],
  offlineScore: number,
  redirectCount: number,
): RiskFlag => {
  const malicious = providerVerdicts.some((p) => p.verdict === 'malicious');
  if (malicious || offlineScore >= 70 || redirectCount > 9) {
    return 'red';
  }

  const suspiciousVerdict = providerVerdicts.some((p) => p.verdict === 'suspicious');
  if (suspiciousVerdict || offlineScore >= 30 || redirectCount > 4) {
    return 'yellow';
  }
  return 'green';
};

const aggregateScore = (
  providerVerdicts: ProviderVerdict[],
  offlineScore: number,
  redirectCount: number,
) => {
  const providerScore = providerVerdicts.reduce((max, current) => Math.max(max, current.score), 0);
  const redirectPenalty = Math.max(0, (redirectCount - 2) * 5);
  return clampScore(providerScore + offlineScore + redirectPenalty);
};

const simulateProviderVerdicts = (url: string): ProviderVerdict[] => {
  const lower = url.toLowerCase();
  const isLikelyPhish =
    lower.includes('secure-') ||
    lower.includes('login') ||
    lower.includes('account-verify') ||
    lower.includes('pay') ||
    lower.includes('wallet') ||
    lower.includes('credential');
  const containsTracking = lower.includes('utm_') || lower.includes('redirect');
  const vtScore = isLikelyPhish ? 70 : containsTracking ? 35 : 8;
  const openPhishScore = lower.includes('phish') || lower.includes('steal') ? 95 : vtScore - 10;

  return [
    {
      provider: 'safeBrowsing',
      verdict: isLikelyPhish ? 'malicious' : containsTracking ? 'suspicious' : 'clean',
      score: clampScore(isLikelyPhish ? 92 : containsTracking ? 45 : 5),
      reasons: isLikelyPhish
        ? ['Подозрительный ключевой паттерн (login/secure)']
        : containsTracking
          ? ['Множественные редиректы/параметры отслеживания']
          : ['Google Safe Browsing не обнаружил угроз'],
    },
    {
      provider: 'virusTotal',
      verdict: vtScore >= 65 ? 'malicious' : vtScore >= 40 ? 'suspicious' : 'clean',
      score: clampScore(vtScore),
      reasons:
        vtScore >= 65
          ? ['Несколько движков VT отметили URL как вредоносный']
          : vtScore >= 40
            ? ['Один-два движка VT дали срабатывание']
            : ['Срабатываний от движков VT не найдено'],
    },
    {
      provider: 'openPhish',
      verdict: openPhishScore > 70 ? 'malicious' : 'clean',
      score: clampScore(openPhishScore),
      reasons:
        openPhishScore > 70
          ? ['Совпадение с паттерном OpenPhish']
          : ['Нет совпадений с OpenPhish'],
    },
  ];
};

const simulateRedirects = (url: string) => {
  try {
    const hostname = new URL(url).hostname;
    const sample = sandboxRedirectSamples[hostname];
    if (sample) {
      return sample.map((entry, index) => ({ url: entry, status: index === sample.length - 1 ? 200 : 302 }));
    }
    return [
      { url, status: 302 },
      { url: `${url}/resolve`, status: 301 },
      { url: `${url}/landing`, status: 200 },
    ];
  } catch (error) {
    return [{ url, status: 200 }];
  }
};

const buildAssessment = (
  url: string,
  providerVerdicts: ProviderVerdict[],
  offlineScore: number,
  redirectChain: RiskAssessment['redirectChain'],
  durationMs: number,
  redirectTruncated: boolean,
  redirectCount: number,
  isTrusted: boolean,
  positiveReasons: string[],
  negativeReasons: string[],
): RiskAssessment => {
  const hasMaliciousProvider = providerVerdicts.some((provider) => provider.verdict === 'malicious');
  const forcedGreen = isTrusted && !hasMaliciousProvider && !redirectTruncated && redirectCount <= 10;
  const flag = redirectTruncated
    ? 'red'
    : calculateFlag(providerVerdicts, offlineScore, redirectCount);
  const finalFlag = forcedGreen ? 'green' : flag;
  const score = aggregateScore(providerVerdicts, offlineScore, redirectCount);
  const pos = new Set<string>(positiveReasons);
  const neg = new Set<string>(negativeReasons);
  if (redirectCount > 3) neg.add('Слишком много переходов по редиректам');
  if (redirectTruncated) neg.add(`Обнаружено больше 10 редиректов (${redirectCount})`);
  if (forcedGreen) {
    pos.clear();
    pos.add('Домен найден в списке проверенных');
  }
  let reasons: string[] = [];
  if (finalFlag === 'green') {
    reasons = Array.from(pos);
  } else if (finalFlag === 'yellow') {
    reasons = Array.from(new Set([...pos, ...neg]));
  } else {
    reasons = Array.from(neg);
  }

  return {
    flag: finalFlag,
    score,
    summary: summarizeFlag(finalFlag, score),
    reasons,
    providerVerdicts,
    redirectChain,
    redirectTotal: redirectCount,
    offlineFindings: [],
    durationMs,
    checkedAt: Date.now(),
    source: providerVerdicts.length ? 'mixed' : 'offline',
  };
};

const fetchRemoteAssessment = async (
  url: string,
  config: ProviderConfig,
): Promise<
  Pick<RiskAssessment, 'providerVerdicts' | 'redirectChain'> & {
    redirectLimitHit?: boolean;
    redirectTotal?: number;
  }
> => {
  const apiBase = resolveApiBase();
  if (!apiBase) {
    const providers = simulateProviderVerdicts(url).filter((p) => config[p.provider]);
    return {
      providerVerdicts: providers,
      redirectChain: simulateRedirects(url),
    };
  }

  try {
    const clientToken = resolveClientToken();
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (clientToken) {
      headers['X-Client-Token'] = clientToken;
    }

    const response = await fetch(`${apiBase}/scan`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ url, config }),
    });

    if (!response.ok) {
      let errorMessage = 'Ошибка при запросе к backend-прокси';
      try {
        const payload = await response.json();
        if (payload?.code === 'SSRF_BLOCKED') {
          throw new Error(SSRF_ERROR_MESSAGE);
        }
        if (payload?.message) {
          errorMessage = payload.message;
        } else if (payload?.error) {
          errorMessage = payload.error;
        }
      } catch (innerError) {
        if (innerError instanceof Error && innerError.message) {
          throw innerError;
        }
      }
      throw new Error(errorMessage);
    }

    const payload = await response.json();
    const rawProviders = Array.isArray(payload?.providerVerdicts) ? payload.providerVerdicts : [];
    const providerVerdicts = rawProviders
      .filter(Boolean)
      .map((provider: ProviderVerdict) => ({
        ...provider,
        reasons: Array.isArray(provider?.reasons) ? provider.reasons : [],
      }));
    const redirectChain = Array.isArray(payload?.redirectChain) ? payload.redirectChain : [];
    return {
      providerVerdicts,
      redirectChain,
      redirectLimitHit: payload?.redirectLimitHit ?? false,
      redirectTotal: payload?.redirectTotal ?? redirectChain.length,
    };
  } catch (error) {
    if (error instanceof Error && error.message === SSRF_ERROR_MESSAGE) {
      throw error;
    }
    return {
      providerVerdicts: [
        config.safeBrowsing
          ? {
              provider: 'safeBrowsing',
              verdict: 'error',
              score: 0,
              reasons: ['Не удалось установить соединение'],
            }
          : null,
        config.virusTotal
          ? {
              provider: 'virusTotal',
              verdict: 'error',
              score: 0,
              reasons: ['Не удалось установить соединение'],
            }
          : null,
        config.openPhish
          ? {
              provider: 'openPhish',
              verdict: 'error',
              score: 0,
              reasons: ['Не удалось установить соединение'],
            }
          : null,
      ].filter(Boolean) as ProviderVerdict[],
      redirectChain: [],
      redirectLimitHit: false,
      redirectTotal: 0,
    };
  }
};

const loadFromStorage = async (url: string): Promise<CachedAssessment | undefined> => {
  try {
    const raw = await AsyncStorage.getItem(`${STORAGE_PREFIX}${url}`);
    if (!raw) return undefined;
    const parsed = JSON.parse(raw) as CachedAssessment;
    if (typeof parsed?.cachedAt !== 'number') {
      await AsyncStorage.removeItem(`${STORAGE_PREFIX}${url}`);
      return undefined;
    }
    if (Date.now() - parsed.cachedAt > STORAGE_TTL_MS) {
      await AsyncStorage.removeItem(`${STORAGE_PREFIX}${url}`);
      return undefined;
    }
    return parsed;
  } catch (error) {
    return undefined;
  }
};

const saveToStorage = async (url: string, assessment: RiskAssessment) => {
  try {
    const cachedAt = Date.now();
    const cacheKey = `${STORAGE_PREFIX}${url}`;
    await AsyncStorage.setItem(
      cacheKey,
      JSON.stringify({ assessment, cachedAt }),
    );

    const index = await loadStorageIndex();
    const fresh = index.filter(
      (entry) => entry.key !== url && cachedAt - entry.cachedAt <= STORAGE_TTL_MS,
    );
    const next = [{ key: url, cachedAt }, ...fresh];
    const trimmed = next.slice(0, STORAGE_MAX_ENTRIES);
    const overflow = next.slice(STORAGE_MAX_ENTRIES);
    await AsyncStorage.setItem(STORAGE_INDEX_KEY, JSON.stringify(trimmed));
    if (overflow.length) {
      await AsyncStorage.multiRemove(overflow.map((entry) => `${STORAGE_PREFIX}${entry.key}`));
    }
  } catch (error) {
  }
};

export const checkUrl = async (
  url: string,
  options?: { forceRefresh?: boolean; config?: ProviderConfig },
): Promise<ScanRecord> => {
  const redirectThreshold = 10;
  const normalized = normalizeUrl(url.trim());
  const registrable = (() => {
    try {
      const host = new URL(normalized).hostname.toLowerCase();
      const parts = host.split('.').filter(Boolean);
      return parts.length > 2 ? parts.slice(-2).join('.') : host;
    } catch (error) {
      return '';
    }
  })();
  if (!options?.forceRefresh) {
    const cachedMemory = cache.get(normalized);
    if (cachedMemory) {
      if (Date.now() - cachedMemory.cachedAt > STORAGE_TTL_MS) {
        cache.delete(normalized);
      } else {
      return {
        id: `${Date.now()}`,
        url: normalized,
        scannedAt: Date.now(),
        assessment: cachedMemory.assessment,
      };
      }
    }
    const cachedStorage = await loadFromStorage(normalized);
    if (cachedStorage) {
      setMemoryCache(normalized, cachedStorage);
      return {
        id: `${Date.now()}`,
        url: normalized,
        scannedAt: Date.now(),
        assessment: cachedStorage.assessment,
      };
    }
  }

  const startedAt = Date.now();
  const config = options?.config ?? defaultProviderConfig;
  const apiBase = resolveApiBase();
  await ensureOpenPhishCache(apiBase);
  const offlineFindings = runOfflineHeuristics(normalized);
  const isTrusted = offlineFindings.some((f) => f.kind === 'whitelist');
  const hasBlocklist = offlineFindings.some((f) => f.kind === 'blocklist');
  const mlFinding = offlineFindings.find((finding) => finding.kind === 'mlModel');
  const mlPrediction = predictOfflineMlRisk(normalized);
  const mlProbabilityFallback = mlPrediction.probability;
  const mlProbability =
    typeof mlFinding?.meta?.probability === 'number'
      ? (mlFinding.meta.probability as number)
      : mlProbabilityFallback;
  const mlModelVersion =
    typeof mlFinding?.meta?.modelVersion === 'string'
      ? (mlFinding.meta.modelVersion as string)
      : mlPrediction.modelVersion;
  const mlReasons =
    Array.isArray(mlFinding?.meta?.reasons) && mlFinding.meta.reasons.length
      ? (mlFinding.meta.reasons.filter((item): item is string => typeof item === 'string') as string[])
      : mlPrediction.reasons;
  const offlineScore = offlineFindings.reduce((sum, entry) => sum + entry.score, 0);
  const positiveReasons = offlineFindings.filter((f) => f.score < 0).map((f) => f.detail);
  const negativeReasons = offlineFindings.filter((f) => f.score >= 0).map((f) => f.detail);
  const offlineVerdictByMl =
    mlProbability >= 0.75 ? 'malicious' : mlProbability >= 0.47 ? 'suspicious' : 'clean';

  const offlineVerdict: ProviderVerdict = {
    provider: 'offline',
    verdict:
      hasBlocklist || offlineScore >= 70 || offlineVerdictByMl === 'malicious'
        ? 'malicious'
        : offlineScore >= 40 || offlineVerdictByMl === 'suspicious'
          ? 'suspicious'
          : 'clean',
    score: clampScore(offlineScore),
    reasons:
      offlineFindings.length
        ? [
            ...offlineFindings.map((f) => f.detail),
            ...(offlineVerdictByMl === 'malicious' || offlineVerdictByMl === 'suspicious'
              ? mlReasons.map((reason) => `ML: ${reason}`)
              : []),
          ]
        : ['Оффлайн проверка: угроз не обнаружено'],
    details: {
      mlProbability,
      mlRiskPercent: Math.round(mlProbability * 100),
      mlModelVersion: mlModelVersion ?? 'offline-lr-v1',
      mlReasons,
      localMatchType: hasBlocklist ? 'blocked' : isTrusted ? 'trusted' : 'none',
      localMatchLabel: hasBlocklist
        ? 'Сайт найден в локальной базе данных опасных сайтов'
        : isTrusted
          ? 'Домен найден в локальном списке доверенных'
          : undefined,
    },
  };

  const { providerVerdicts, redirectChain, redirectLimitHit, redirectTotal } = await fetchRemoteAssessment(
    normalized,
    config,
  );
  const adjustedProviders: ProviderVerdict[] = providerVerdicts.map((provider) => {
    const reasons = Array.isArray(provider.reasons) ? provider.reasons : [];
    const normalizedProvider = { ...provider, reasons };
    if (
      isTrusted &&
      normalizedProvider.provider === 'virusTotal' &&
      normalizedProvider.verdict === 'malicious' &&
      normalizedProvider.score <= 50
    ) {
      return {
        ...normalizedProvider,
        verdict: 'suspicious',
        reasons: [...reasons, 'VT: понижено для доверенного домена'],
      };
    }
    return normalizedProvider;
  });
  adjustedProviders.forEach((p) => {
    if (p.verdict === 'malicious' || p.verdict === 'suspicious') {
      p.reasons.forEach((r) => negativeReasons.push(r));
    } else if (p.verdict === 'clean') {
      if (p.provider === 'safeBrowsing' && p.reasons?.length) {
        positiveReasons.push('Safe Browsing: угрозы не обнаружены');
      }
    }
  });

  const totalRedirects = redirectTotal ?? redirectChain.length;
  const redirectTruncated = Boolean(redirectLimitHit) || totalRedirects > redirectThreshold;
  const limitedRedirects = redirectTruncated ? redirectChain.slice(0, 20) : redirectChain.slice(0, 20);
  const allProviders: ProviderVerdict[] = config.offline
    ? [offlineVerdict, ...adjustedProviders]
    : adjustedProviders;
  const assessment = buildAssessment(
    normalized,
    allProviders,
    offlineScore,
    limitedRedirects,
    Date.now() - startedAt,
    redirectTruncated,
    totalRedirects,
    isTrusted,
    positiveReasons,
    negativeReasons,
  );

  assessment.offlineFindings = offlineFindings;
  setMemoryCache(normalized, { assessment, cachedAt: Date.now() });
  saveToStorage(normalized, assessment);

  return {
    id: `${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
    url: normalized,
    scannedAt: Date.now(),
    assessment,
  };
};
