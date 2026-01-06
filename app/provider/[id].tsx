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
  stats?: Record<string, number>;
  categories?: Record<string, string>;
  last_analysis_status?: string;
  last_analysis_date?: number;
  title?: string;
  reputation?: number;
  results?: Record<
    string,
    {
      category?: string;
      result?: string;
      method?: string;
      engine_name?: string;
    }
  >;
  status?: string;
  url?: string;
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
  const providerReasons = provider && Array.isArray(provider.reasons) ? provider.reasons : [];
  const redirectChain = Array.isArray(last?.assessment.redirectChain) ? last?.assessment.redirectChain : [];
  const redirectTotal = last?.assessment.redirectTotal ?? redirectChain.length;
  const redirectView = id === 'redirects';
  const screenTitle = redirectView ? 'Редиректы' : provider?.provider ?? 'Provider';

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
            {vtDetails ? (
              <View style={styles.section}>
                <Text style={[styles.sectionTitle, { color: palette.text }]}>Детали VirusTotal</Text>
                {vtDetails.stats && (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    Статистика: malicious {vtDetails.stats.malicious ?? 0}, suspicious {vtDetails.stats.suspicious ?? 0},
                    harmless {vtDetails.stats.harmless ?? 0}, undetected {vtDetails.stats.undetected ?? 0}
                  </Text>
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
                    {Object.entries(vtDetails.results)
                      .filter(([, value]) => value?.category && value.category !== 'undetected' && value.category !== 'harmless')
                      .slice(0, 10)
                      .map(([engine, value]) => (
                        <Text key={engine} style={[styles.reason, { color: palette.muted }]}>
                          • {engine}: {value.category}
                        </Text>
                      ))}
                  </View>
                )}
              </View>
            ) : provider ? (
              <View style={styles.section}>
                <Text style={[styles.sectionTitle, { color: palette.text }]}>Детали</Text>
                {provider.details ? (
                  <Text style={[styles.reason, { color: palette.muted }]}>
                    {JSON.stringify(provider.details)}
                  </Text>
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
