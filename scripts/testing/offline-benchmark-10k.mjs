import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

let runOfflineHeuristics;
let setOpenPhishCache;
let predictOfflineMlRisk;

const OPENPHISH_FEED_URL = 'https://openphish.com/feed.txt';
const URLHAUS_FEED_URL = 'https://urlhaus.abuse.ch/downloads/text/';
const UMBRELLA_TOP_1M_URL = 'https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip';

const SAMPLE_SIZE = Number(process.env.BENCHMARK_SAMPLE_SIZE || 10000);
const MALICIOUS_RATIO = Number(process.env.BENCHMARK_MALICIOUS_RATIO || 0.5);
const MALICIOUS_TARGET = Math.max(100, Math.floor(SAMPLE_SIZE * MALICIOUS_RATIO));
const BENIGN_TARGET = Math.max(100, SAMPLE_SIZE - MALICIOUS_TARGET);
const USE_OPENPHISH_CACHE = process.env.BENCHMARK_USE_OPENPHISH_CACHE !== 'false';
const MALICIOUS_SOURCE = process.env.BENCHMARK_MALICIOUS_SOURCE || 'mixed';
const REPORT_TAG = process.env.BENCHMARK_REPORT_TAG || MALICIOUS_SOURCE;

const normalizeUrl = (value) => {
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
  for (let index = list.length - 1; index > 0; index -= 1) {
    const random = Math.floor(Math.random() * (index + 1));
    [list[index], list[random]] = [list[random], list[index]];
  }
  return list.slice(0, size);
};

const parseOpenPhish = async () => {
  const response = await fetch(OPENPHISH_FEED_URL);
  if (!response.ok) throw new Error(`OpenPhish fetch failed: ${response.status}`);
  const text = await response.text();
  return [
    ...new Set(
      text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => normalizeUrl(line))
        .filter(Boolean),
    ),
  ];
};

const parseUrlHaus = async () => {
  const response = await fetch(URLHAUS_FEED_URL);
  if (!response.ok) throw new Error(`URLHaus fetch failed: ${response.status}`);
  const text = await response.text();
  return [
    ...new Set(
      text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith('#'))
        .map((line) => normalizeUrl(line))
        .filter(Boolean),
    ),
  ];
};

const parseUmbrella = async () => {
  const tempDir = await mkdtemp(join(tmpdir(), 'safeqr-bench-'));
  const zipPath = join(tempDir, 'top-1m.csv.zip');
  try {
    const response = await fetch(UMBRELLA_TOP_1M_URL);
    if (!response.ok) throw new Error(`Umbrella fetch failed: ${response.status}`);
    const arrayBuffer = await response.arrayBuffer();
    await writeFile(zipPath, Buffer.from(arrayBuffer));
    const csv = execFileSync('unzip', ['-p', zipPath], { encoding: 'utf8', maxBuffer: 1024 * 1024 * 220 });
    return [
      ...new Set(
        csv
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean)
          .map((line) => line.split(',')[1])
          .filter(Boolean)
          .map((domain) => normalizeUrl(`https://${domain}/`))
          .filter(Boolean),
      ),
    ];
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
};

const classifyOffline = (url) => {
  const findings = runOfflineHeuristics(url);
  const score = findings.reduce((sum, item) => sum + item.score, 0);
  const hasBlocklist = findings.some((item) => item.kind === 'blocklist');
  const ml = predictOfflineMlRisk(url);
  const verdict =
    hasBlocklist || score >= 70 || ml.probability >= 0.75
      ? 'malicious'
      : score >= 40 || ml.probability >= 0.47
        ? 'suspicious'
        : 'clean';
  return {
    verdict,
    score,
    mlProbability: ml.probability,
    reasons: findings.map((item) => item.detail).slice(0, 6),
    kinds: findings.map((item) => item.kind),
  };
};

const escapeCsv = (value) => {
  const raw = String(value ?? '');
  if (raw.includes(',') || raw.includes('"') || raw.includes('\n')) {
    return `"${raw.replace(/"/g, '""')}"`;
  }
  return raw;
};

const run = async () => {
  if (!runOfflineHeuristics || !setOpenPhishCache || !predictOfflineMlRisk) {
    const heuristicsModule = await import('../../services/offline-heuristics.ts');
    const mlModule = await import('../../services/offline-ml.ts');
    runOfflineHeuristics = heuristicsModule.runOfflineHeuristics;
    setOpenPhishCache = heuristicsModule.setOpenPhishCache;
    predictOfflineMlRisk = mlModule.predictOfflineMlRisk;
  }

  await mkdir(join(process.cwd(), 'reports'), { recursive: true });
  console.log('[bench] downloading datasets...');
  const [openPhish, urlHaus, umbrella] = await Promise.all([parseOpenPhish(), parseUrlHaus(), parseUmbrella()]);
  const maliciousPool =
    MALICIOUS_SOURCE === 'openphish'
      ? [...openPhish]
      : MALICIOUS_SOURCE === 'urlhaus'
        ? [...urlHaus]
        : [...new Set([...openPhish, ...urlHaus])];
  const benignPool = umbrella.filter((url) => !maliciousPool.includes(url));

  const malicious = sampleInPlace([...maliciousPool], MALICIOUS_TARGET);
  const benign = sampleInPlace([...benignPool], BENIGN_TARGET);
  const dataset = [
    ...malicious.map((url) => ({ url, label: 'malicious' })),
    ...benign.map((url) => ({ url, label: 'benign' })),
  ];
  sampleInPlace(dataset, dataset.length);

  if (USE_OPENPHISH_CACHE) {
    setOpenPhishCache(openPhish);
  } else {
    setOpenPhishCache([]);
  }

  console.log(`[bench] running offline checks on ${dataset.length} urls...`);
  const rows = [];
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;

  for (const item of dataset) {
    const prediction = classifyOffline(item.url);
    const predictedDangerous = prediction.verdict === 'malicious' || prediction.verdict === 'suspicious';
    const actualDangerous = item.label === 'malicious';

    if (predictedDangerous && actualDangerous) tp += 1;
    if (!predictedDangerous && !actualDangerous) tn += 1;
    if (predictedDangerous && !actualDangerous) fp += 1;
    if (!predictedDangerous && actualDangerous) fn += 1;

    rows.push({
      url: item.url,
      actualLabel: item.label,
      predictedVerdict: prediction.verdict,
      predictedDangerous: predictedDangerous ? 1 : 0,
      offlineScore: prediction.score,
      mlRiskPercent: Math.round(prediction.mlProbability * 100),
      findingKinds: prediction.kinds.join('|'),
      reasons: prediction.reasons.join(' | '),
      error: predictedDangerous === actualDangerous ? 0 : 1,
    });
  }

  const total = rows.length;
  const errors = fp + fn;
  const precision = tp / Math.max(1, tp + fp);
  const recall = tp / Math.max(1, tp + fn);
  const specificity = tn / Math.max(1, tn + fp);
  const falsePositiveRate = fp / Math.max(1, fp + tn);
  const falseNegativeRate = fn / Math.max(1, fn + tp);
  const balancedAccuracy = (recall + specificity) / 2;
  const mccDenominator = Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn));
  const mcc = mccDenominator > 0 ? (tp * tn - fp * fn) / mccDenominator : 0;
  const f1 = (2 * precision * recall) / Math.max(1e-9, precision + recall);
  const accuracy = (tp + tn) / Math.max(1, total);

  const summary = {
    generatedAt: new Date().toISOString(),
    total,
    malicious: malicious.length,
    benign: benign.length,
    confusion: { tp, tn, fp, fn },
    metrics: {
      accuracy: Number(accuracy.toFixed(6)),
      precision: Number(precision.toFixed(6)),
      recall: Number(recall.toFixed(6)),
      specificity: Number(specificity.toFixed(6)),
      falsePositiveRate: Number(falsePositiveRate.toFixed(6)),
      falseNegativeRate: Number(falseNegativeRate.toFixed(6)),
      balancedAccuracy: Number(balancedAccuracy.toFixed(6)),
      mcc: Number(mcc.toFixed(6)),
      f1: Number(f1.toFixed(6)),
      errorsPer100: Number(((errors / total) * 100).toFixed(2)),
    },
    benchmarkConfig: {
      sampleSize: SAMPLE_SIZE,
      maliciousRatio: MALICIOUS_RATIO,
      useOpenPhishCache: USE_OPENPHISH_CACHE,
      maliciousSource: MALICIOUS_SOURCE,
    },
  };

  const summaryPath = join(process.cwd(), 'reports', `offline-benchmark-10k-summary-${REPORT_TAG}.json`);
  const csvPath = join(process.cwd(), 'reports', `offline-benchmark-10k-results-${REPORT_TAG}.csv`);
  await writeFile(summaryPath, JSON.stringify(summary, null, 2), 'utf8');

  const header = [
    'url',
    'actualLabel',
    'predictedVerdict',
    'predictedDangerous',
    'offlineScore',
    'mlRiskPercent',
    'findingKinds',
    'reasons',
    'error',
  ].join(',');
  const lines = rows.map((row) =>
    [
      row.url,
      row.actualLabel,
      row.predictedVerdict,
      row.predictedDangerous,
      row.offlineScore,
      row.mlRiskPercent,
      row.findingKinds,
      row.reasons,
      row.error,
    ]
      .map(escapeCsv)
      .join(','),
  );
  await writeFile(csvPath, `${header}\n${lines.join('\n')}\n`, 'utf8');

  console.log(`[bench] summary=${summaryPath}`);
  console.log(`[bench] csv=${csvPath}`);
  console.log(
    `[bench] f1=${summary.metrics.f1} recall=${summary.metrics.recall} precision=${summary.metrics.precision} fpr=${summary.metrics.falsePositiveRate} errorsPer100=${summary.metrics.errorsPer100}`,
  );
};

run().catch((error) => {
  console.error('[bench] failed:', error);
  process.exit(1);
});
