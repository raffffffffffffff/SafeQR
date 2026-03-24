export type OfflineMlModel = {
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
  featureNames: [
  "urlLengthNorm",
  "hostLengthNorm",
  "pathLengthNorm",
  "queryParamsNorm",
  "entropyNorm",
  "digitRatio",
  "hyphenRatio",
  "subdomainNorm",
  "hasIp",
  "hasPunycode",
  "hasMixedScript",
  "hasNonAscii",
  "hasSuspiciousTld",
  "hasKeyword",
  "hasStrongKeyword",
  "hasBrandKeyword",
  "isSuspiciousHosting",
  "isShortener",
  "hasCryptoKeyword",
  "hasRandomSubdomain",
  "hasDeepPathToken",
  "isPagesDevHost"
],
  weights: [0.257797,-0.533998,0.726148,0.046274,-0.914858,2.003449,-0.118989,-0.180437,2.709933,0.00309,0,0,0.742708,-0.057028,-0.006429,-0.247961,0.254871,0,-0.020322,-0.828575,1.319613,0.01477],
  bias: -0.602564,
  thresholds: {
    red: 0.75,
    yellow: 0.47,
    green: 0.2,
  },
  trainedAt: '2026-03-01T15:57:27.685Z',
  samples: {
    malicious: 15000,
    benign: 15000,
  },
};
