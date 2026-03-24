import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

import { runOfflineHeuristics, setOpenPhishCache } from '@/services/offline-heuristics';
import { predictOfflineMlRisk } from '@/services/offline-ml';
import type { OfflineFinding } from '@/types/security';

type UnitCase = {
  name: string;
  url: string;
  expected: 'malicious_like' | 'suspicious_like' | 'benign_like';
  minMlProb?: number;
  maxMlProb?: number;
  requiredKinds?: OfflineFinding['kind'][];
  forbiddenKinds?: OfflineFinding['kind'][];
};

const cases: UnitCase[] = [
  {
    name: 'phish-pages-dev-dapp',
    url: 'https://dappsapinodehub.pages.dev/',
    expected: 'malicious_like',
    minMlProb: 0.8,
  },
  {
    name: 'phish-sbs-random-subdomain',
    url: 'https://ol-xpaczka.pidorasfhdsj234.sbs/lk/ipko/31040635/',
    expected: 'malicious_like',
    minMlProb: 0.75,
  },
  {
    name: 'phish-freefire-sbs',
    url: 'http://configfreefire.sbs',
    expected: 'malicious_like',
    minMlProb: 0.75,
  },
  {
    name: 'phish-rpc-pages-dev',
    url: 'https://rpcsecuredappn.pages.dev/',
    expected: 'malicious_like',
    minMlProb: 0.8,
    requiredKinds: ['mlModel', 'hosting'],
  },
  {
    name: 'phish-control-pages-dev',
    url: 'https://controlossss.pages.dev/',
    expected: 'suspicious_like',
    minMlProb: 0.55,
    requiredKinds: ['mlModel', 'hosting'],
  },
  {
    name: 'phish-ip-login',
    url: 'http://185.199.110.153/login',
    expected: 'suspicious_like',
    requiredKinds: ['ipAddress'],
  },
  {
    name: 'phish-shortener',
    url: 'https://qrco.de/bgTOAF',
    expected: 'benign_like',
    requiredKinds: ['shortener'],
    maxMlProb: 0.55,
  },
  {
    name: 'phish-web3-rpc',
    url: 'https://wallet-rpc-connect.pages.dev/connect',
    expected: 'malicious_like',
    minMlProb: 0.75,
    requiredKinds: ['mlModel', 'hosting'],
  },
  {
    name: 'phish-punycode',
    url: 'https://xn--80ak6aa92e.com/login',
    expected: 'suspicious_like',
    requiredKinds: ['punycode'],
  },
  {
    name: 'phish-mixed-script',
    url: 'https://gооgle.com',
    expected: 'suspicious_like',
    requiredKinds: ['punycode', 'homoglyph'],
  },
  {
    name: 'phish-openphish-host-hit',
    url: 'https://dappsapinodehub.pages.dev/path/new',
    expected: 'malicious_like',
    minMlProb: 0.8,
    requiredKinds: ['blocklist'],
  },
  {
    name: 'suspicious-long-query',
    url: 'https://example.com/login?token=aaaaaaaaaaaaaaaaaaaa&session=bbbbbbbbbbbbbbbbbbbb&ref=cccccccccccccccccccc&step=dddddddddddddddddddd&uid=eeeeeeeeeeeeeeeeeeee&next=ffffffffffffffffffff',
    expected: 'benign_like',
    requiredKinds: ['parameters', 'keyword'],
    maxMlProb: 0.6,
  },
  {
    name: 'benign-google',
    url: 'https://google.com',
    expected: 'benign_like',
    maxMlProb: 0.6,
    requiredKinds: ['whitelist'],
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-openai',
    url: 'https://openai.com',
    expected: 'benign_like',
    maxMlProb: 0.65,
    requiredKinds: ['whitelist'],
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-tbank',
    url: 'https://tbank.ru',
    expected: 'benign_like',
    maxMlProb: 0.6,
    requiredKinds: ['whitelist'],
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-sber',
    url: 'https://sberbank.ru',
    expected: 'benign_like',
    maxMlProb: 0.65,
    requiredKinds: ['whitelist'],
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-github',
    url: 'https://github.com',
    expected: 'benign_like',
    maxMlProb: 0.7,
    requiredKinds: ['whitelist'],
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-amazonaws',
    url: 'https://s3.amazonaws.com',
    expected: 'benign_like',
    maxMlProb: 0.75,
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-office-net',
    url: 'https://login.office.net',
    expected: 'benign_like',
    maxMlProb: 0.75,
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-fbcdn',
    url: 'https://video.xx.fbcdn.net',
    expected: 'benign_like',
    maxMlProb: 0.75,
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-whatsapp-net',
    url: 'https://mmg.whatsapp.net',
    expected: 'benign_like',
    maxMlProb: 0.75,
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-cloudflare',
    url: 'https://developers.cloudflare.com',
    expected: 'benign_like',
    maxMlProb: 0.75,
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-medium-url',
    url: 'https://openai.com/research',
    expected: 'benign_like',
    maxMlProb: 0.7,
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-yandex',
    url: 'https://yandex.ru',
    expected: 'benign_like',
    maxMlProb: 0.7,
    requiredKinds: ['whitelist'],
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'benign-vk',
    url: 'https://vk.com',
    expected: 'benign_like',
    maxMlProb: 0.7,
    requiredKinds: ['whitelist'],
    forbiddenKinds: ['blocklist'],
  },
  {
    name: 'suspicious-brand-on-third-party',
    url: 'https://secure-google-login.verification-center.net',
    expected: 'suspicious_like',
    requiredKinds: ['brand', 'keyword'],
  },
  {
    name: 'suspicious-subdomain-chain',
    url: 'https://a.b.c.d.e.f.example.com/path',
    expected: 'benign_like',
    requiredKinds: ['subdomain'],
    maxMlProb: 0.6,
  },
];

const calcOfflineVerdict = (url: string) => {
  const findings = runOfflineHeuristics(url);
  const score = findings.reduce((sum, item) => sum + item.score, 0);
  const hasBlocklist = findings.some((item) => item.kind === 'blocklist');
  const mlFinding = findings.find((item) => item.kind === 'mlModel');
  const mlProbability =
    typeof mlFinding?.meta?.probability === 'number' ? (mlFinding.meta.probability as number) : predictOfflineMlRisk(url).probability;
  const verdict =
    hasBlocklist || score >= 70 || mlProbability >= 0.75
      ? 'malicious'
      : score >= 40 || mlProbability >= 0.47
        ? 'suspicious'
        : 'clean';
  return { verdict, score, mlProbability, findings };
};

const run = async () => {
  await mkdir(join(process.cwd(), 'reports'), { recursive: true });
  setOpenPhishCache(['https://dappsapinodehub.pages.dev/']);

  const results = cases.map((testCase) => {
    const { verdict, score, mlProbability, findings } = calcOfflineVerdict(testCase.url);
    const kinds = findings.map((item) => item.kind);
    let passed = true;
    const failures: string[] = [];

    if (testCase.expected === 'malicious_like' && verdict === 'clean') {
      passed = false;
      failures.push('verdict is clean for malicious-like case');
    }
    if (testCase.expected === 'suspicious_like' && verdict === 'clean') {
      passed = false;
      failures.push('verdict is clean for suspicious-like case');
    }
    if (testCase.expected === 'benign_like' && verdict === 'malicious') {
      passed = false;
      failures.push('verdict is malicious for benign-like case');
    }
    if (typeof testCase.minMlProb === 'number' && mlProbability < testCase.minMlProb) {
      passed = false;
      failures.push(`mlProbability ${mlProbability.toFixed(3)} < ${testCase.minMlProb}`);
    }
    if (typeof testCase.maxMlProb === 'number' && mlProbability > testCase.maxMlProb) {
      passed = false;
      failures.push(`mlProbability ${mlProbability.toFixed(3)} > ${testCase.maxMlProb}`);
    }
    if (Array.isArray(testCase.requiredKinds)) {
      testCase.requiredKinds.forEach((kind) => {
        if (!kinds.includes(kind)) {
          passed = false;
          failures.push(`required kind missing: ${kind}`);
        }
      });
    }
    if (Array.isArray(testCase.forbiddenKinds)) {
      testCase.forbiddenKinds.forEach((kind) => {
        if (kinds.includes(kind)) {
          passed = false;
          failures.push(`forbidden kind present: ${kind}`);
        }
      });
    }

    return {
      ...testCase,
      passed,
      failures,
      verdict,
      score,
      mlProbability: Number(mlProbability.toFixed(4)),
      kinds,
      reasons: findings.map((item) => item.detail).slice(0, 5),
    };
  });

  const passed = results.filter((result) => result.passed).length;
  const total = results.length;
  const summary = {
    total,
    passed,
    failed: total - passed,
    passRate: Number(((passed / total) * 100).toFixed(2)),
    generatedAt: new Date().toISOString(),
  };

  const report = { summary, results };
  const reportPath = join(process.cwd(), 'reports', 'offline-unit-report.json');
  await writeFile(reportPath, JSON.stringify(report, null, 2), 'utf8');

  console.log(`[unit] total=${summary.total} passed=${summary.passed} failed=${summary.failed} passRate=${summary.passRate}%`);
  console.log(`[unit] report=${reportPath}`);
  if (summary.failed > 0) {
    process.exitCode = 1;
  }
};

run().catch((error) => {
  console.error('[unit] failed:', error);
  process.exit(1);
});
