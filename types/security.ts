export type RiskFlag = 'green' | 'yellow' | 'red';

export type RedirectHop = {
  url: string;
  status?: number;
  latencyMs?: number;
};

export type ProviderId = 'safeBrowsing' | 'virusTotal' | 'openPhish' | 'offline';

export type ProviderVerdict = {
  provider: ProviderId;
  verdict: 'clean' | 'suspicious' | 'malicious' | 'error';
  score: number; // 0..100
  reasons: string[];
  updatedAt?: number;
  details?: Record<string, unknown>;
};

export type OfflineFinding = {
  kind:
    | 'homoglyph'
    | 'mixedScript'
    | 'punycode'
    | 'suspiciousTld'
    | 'whitelist'
    | 'blocklist'
    | 'anomaly'
    | 'ipAddress'
    | 'subdomain'
    | 'keyword'
    | 'length'
    | 'entropy'
    | 'brand'
    | 'parameters'
    | 'hosting'
    | 'shortener'
    | 'mlModel';
  detail: string;
  score: number;
  meta?: Record<string, unknown>;
};

export type RiskAssessment = {
  flag: RiskFlag;
  score: number; // 0..100
  summary: string;
  reasons: string[];
  providerVerdicts: ProviderVerdict[];
  redirectChain: RedirectHop[];
  redirectTotal?: number;
  offlineFindings: OfflineFinding[];
  durationMs?: number;
  checkedAt: number;
  source: 'offline' | 'remote' | 'mixed';
};

export type ScanRecord = {
  id: string;
  url: string;
  scannedAt: number;
  assessment: RiskAssessment;
};

export type CheckRequest = {
  url: string;
  forceRefresh?: boolean;
};

export type CachedAssessment = {
  assessment: RiskAssessment;
  cachedAt: number;
};

export type ProviderConfig = {
  safeBrowsing: boolean;
  virusTotal: boolean;
  openPhish: boolean;
  offline: boolean;
};
