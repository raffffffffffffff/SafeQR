import { Stack, useLocalSearchParams, useRouter } from 'expo-router';
import React from 'react';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import { RiskBadge } from '@/components/security/risk-badge';
import { Colors } from '@/constants/theme';
import { FlagColors } from '@/constants/security';
import { useColorScheme } from '@/hooks/use-color-scheme';
import { useScanContext } from '@/providers/scan-context';
import { RedirectChain } from '@/components/security/redirect-chain';

const verdictColors: Record<string, string> = {
  malicious: FlagColors.red,
  suspicious: FlagColors.yellow,
  clean: FlagColors.green,
  error: '#9ca3af',
};

type VirusTotalDetails = {
  stats?: Record<string, number> | string;
  categories?: Record<string, string>;
  last_analysis_status?: string;
  last_analysis_date?: number;
  title?: string;
  reputation?: number;
  detectedCount?: number;
  results?: Record<
    string,
    {
      category?: string;
      result?: string;
      method?: string;
      engine_name?: string;
    }
  > | string;
  status?: string;
  url?: string;
};

type OfflineDetails = {
  mlProbability?: number;
  mlRiskPercent?: number;
  mlModelVersion?: string;
  mlReasons?: string[];
};

export default function ProviderDetailsScreen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const router = useRouter();
  const { last } = useScanContext();
  const colorScheme = useColorScheme();
  const isDark = colorScheme === 'dark';
  const palette = {
    bg: Colors[colorScheme].background,
    text: isDark ? '#e5e7eb' : '#0f172a',
    muted: isDark ? '#cbd5e1' : '#475569',
    card: isDark ? '#0f172a' : '#fff',
    border: isDark ? '#1f2937' : '#e2e8f0',
  };

  const provider = last?.assessment.providerVerdicts.find((p) => p.provider === id);
  const vtDetails = provider?.details as VirusTotalDetails | undefined;
  const offlineDetails = provider?.details as OfflineDetails | undefined;
  const providerReasons = provider && Array.isArray(provider.reasons) ? provider.reasons : [];
  const redirectChain = Array.isArray(last?.assessment.redirectChain) ? last?.assessment.redirectChain : [];
  const redirectTotal = last?.assessment.redirectTotal ?? redirectChain.length;
  const redirectView = id === 'redirects';
  const screenTitle = redirectView ? 'Редиректы' : provider?.provider ?? 'Provider';
  const isVirusTotal = provider?.provider === 'virusTotal';
  const parseObject = (value: unknown): Record<string, unknown> | undefined => {
    if (!value) return undefined;
    if (typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>;
    if (typeof value === 'string') {
      try {
        const parsed = JSON.parse(value);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return parsed as Record<string, unknown>;
        }
      } catch {
        return undefined;
      }
    }
    return undefined;
  };
  const toNumber = (value: unknown): number | undefined => {
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (typeof value === 'string') {
      const parsed = Number(value);
      return Number.isFinite(parsed) ? parsed : undefined;
    }
    return undefined;
  };
  const formatDetailsValue = (value: unknown): string => {
    if (value === null || value === undefined) return 'нет данных';
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      return String(value);
    }
    if (Array.isArray(value)) {
      if (!value.length) return '[]';
      return value
        .slice(0, 5)
        .map((item) => (typeof item === 'string' || typeof item === 'number' ? String(item) : 'объект'))
        .join(', ');
    }
    if (typeof value === 'object') return 'объект данных';
    return String(value);
  };
  const vtStats = parseObject(vtDetails?.stats);
  const vtResults = parseObject(vtDetails?.results);
  const vtDetections = vtResults
    ? Object.entries(vtResults)
        .map(([engine, raw]) => {
          const row = parseObject(raw);
          const category = typeof row?.category === 'string' ? row.category : '';
          return { engine, category };
        })
        .filter((row) => row.category && row.category !== 'undetected' && row.category !== 'harmless')
        .slice(0, 10)
    : [];
  const genericDetails = provider?.details ? parseObject(provider.details) : undefined;

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: palette.bg }}>
      <Stack.Screen options={{ title: screenTitle, headerShown: true }} />
      <ScrollView contentContainerStyle={[styles.container, { backgroundColor: palette.bg }]}>
        {redirectView && last ? (
          <View style={[styles.card, { borderColor: palette.border, backgroundColor: palette.card }]}>
            <Text style={[styles.title, { color: palette.text }]}>Редиректы</Text>
            <Text style={[styles.reason, { color: palette.muted }]}>
              Обнаружено: {redirectTotal}
            </Text>
            <RedirectChain redirects={redirectChain} stack />
          </View>
        ) : !provider ? (
          <View style={[styles.card, { borderColor: palette.border, backgroundColor: palette.card }]}>
            <Text style={[styles.text, { color: palette.text }]}>
              Данных по провайдеру нет. Выполните сканирование и попробуйте снова.
            </Text>
            <Pressable onPress={() => router.back()} style={styles.button}>
              <Text style={styles.buttonText}>Назад</Text>
            </Pressable>
          </View>
        ) : (
          <View style={[styles.card, { borderColor: palette.border, backgroundColor: palette.card }]}>
            <RiskBadge flag={last?.assessment.flag ?? 'green'} />
            <View style={styles.row}>
              <Text style={[styles.title, { color: palette.text }]}>{provider.provider}</Text>
              <View style={[styles.score, { borderColor: verdictColors[provider.verdict] ?? palette.border }]}>
                <Text style={[styles.scoreText, { color: verdictColors[provider.verdict] ?? palette.text }]}>
                  {provider.score}
                </Text>
              </View>
            </View>
            <View style={styles.section}>
              <Text style={[styles.sectionTitle, { color: palette.text }]}>Причины</Text>
              {providerReasons.map((r, idx) => (
                <Text key={`${r}-${idx}`} style={[styles.reason, { color: palette.muted }]}>
                  • {r}
                </Text>
              ))}
              {!providerReasons.length && (
                <Text style={[styles.reason, { color: palette.muted }]}>Нет данных</Text>
              )}
            </View>
            {isVirusTotal && vtDetails ? (
              <View style={styles.section}>
                <Text style={[styles.sectionTitle, { color: palette.text }]}>Детали VirusTotal</Text>
                {vtStats && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Статистика: malicious {toNumber(vtStats.malicious) ?? 0}, suspicious {toNumber(vtStats.suspicious) ?? 0},
                    harmless {toNumber(vtStats.harmless) ?? 0}, undetected {toNumber(vtStats.undetected) ?? 0}
                  </Text>
                )}
                {typeof vtDetails.detectedCount === 'number' && (
                  <Text style={[styles.reason, { color: palette.muted }]}>Сработавших движков: {vtDetails.detectedCount}</Text>
                )}
                {vtDetails.categories && Object.keys(vtDetails.categories).length > 0 && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Категории: {Object.values(vtDetails.categories).join(', ')}
                  </Text>
                )}
                {vtDetails.last_analysis_date && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Анализ: {new Date(vtDetails.last_analysis_date * 1000).toLocaleString()}
                  </Text>
                )}
                {vtDetails.last_analysis_status && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Статус: {String(vtDetails.last_analysis_status)}
                  </Text>
                )}
                {vtDetails.title && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Title: {String(vtDetails.title)}
                  </Text>
                )}
                {vtDetails.reputation !== undefined && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Reputation: {String(vtDetails.reputation)}
                  </Text>
                )}
                {vtDetails.results && (
                  <View style={styles.section}>
                    <Text style={[styles.sectionTitle, { color: palette.text }]}>Детекты движков</Text>
                    {vtDetections.map((item) => (
                      <Text key={item.engine} style={[styles.reason, { color: palette.muted }]}>
                        • {item.engine}: {item.category}
                      </Text>
                    ))}
                    {!vtDetections.length && (
                      <Text style={[styles.reason, { color: palette.muted }]}>Угроз не обнаружено</Text>
                    )}
                  </View>
                )}
              </View>
            ) : provider?.provider === 'offline' && offlineDetails ? (
              <View style={styles.section}>
                <Text style={[styles.sectionTitle, { color: palette.text }]}>Детали ML</Text>
                {typeof offlineDetails.mlRiskPercent === 'number' && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    ML риск: {offlineDetails.mlRiskPercent}%
                  </Text>
                )}
                {typeof offlineDetails.mlProbability === 'number' && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Вероятность фишинга: {offlineDetails.mlProbability.toFixed(3)}
                  </Text>
                )}
                {offlineDetails.mlModelVersion && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Модель: {offlineDetails.mlModelVersion}
                  </Text>
                )}
                {Array.isArray(offlineDetails.mlReasons) && offlineDetails.mlReasons.length > 0 && (
                  <View style={styles.section}>
                    <Text style={[styles.sectionTitle, { color: palette.text }]}>Почему ML считает ссылку опасной</Text>
                    {offlineDetails.mlReasons.map((reason, index) => (
                      <Text key={`${reason}-${index}`} style={[styles.reason, { color: palette.muted }]}>
                        • {reason}
                      </Text>
                    ))}
                  </View>
                )}
              </View>
            ) : provider ? (
              <View style={styles.section}>
                <Text style={[styles.sectionTitle, { color: palette.text }]}>Детали</Text>
                {genericDetails ? (
                  Object.entries(genericDetails).map(([key, value]) => (
                    <Text key={key} style={[styles.reason, { color: palette.muted }]}>
                      {key}: {formatDetailsValue(value)}
                    </Text>
                  ))
                ) : (
                  <Text style={[styles.reason, { color: palette.muted }]}>Нет доп. данных</Text>
                )}
              </View>
            ) : null}
          </View>
        )}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: {
    padding: 16,
    gap: 16,
  },
  card: {
    borderWidth: 1,
    borderRadius: 16,
    padding: 14,
    gap: 12,
  },
  text: {
    fontSize: 15,
  },
  button: {
    marginTop: 8,
    padding: 10,
    backgroundColor: '#0fa958',
    borderRadius: 10,
    alignItems: 'center',
  },
  buttonText: {
    color: '#0b1727',
    fontWeight: '700',
  },
  row: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  title: {
    fontSize: 18,
    fontWeight: '800',
  },
  score: {
    borderWidth: 1,
    borderRadius: 10,
    paddingHorizontal: 10,
    paddingVertical: 4,
  },
  scoreText: {
    fontSize: 15,
    fontWeight: '700',
  },
  section: {
    gap: 6,
  },
  sectionTitle: {
    fontSize: 15,
    fontWeight: '800',
  },
  reason: {
    fontSize: 13,
  },
});
