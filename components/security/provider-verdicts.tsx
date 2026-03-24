import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { useRouter } from 'expo-router';

import { FlagColors } from '@/constants/security';
import { useColorScheme } from '@/hooks/use-color-scheme';
import type { ProviderVerdict } from '@/types/security';

const providerNames: Record<ProviderVerdict['provider'], string> = {
  safeBrowsing: 'Google Safe Browsing',
  virusTotal: 'VirusTotal',
  openPhish: 'OpenPhish',
  offline: 'Оффлайн проверка',
};

const verdictColor = (verdict: ProviderVerdict['verdict']) => {
  if (verdict === 'malicious') return FlagColors.red;
  if (verdict === 'suspicious') return FlagColors.yellow;
  return FlagColors.green;
};

type Props = {
  providerVerdicts: ProviderVerdict[];
  redirectCount?: number;
  redirectLimitHit?: boolean;
};

export const ProviderVerdicts = ({ providerVerdicts, redirectCount = 0, redirectLimitHit }: Props) => {
  const isDark = useColorScheme() === 'dark';
  const router = useRouter();
  const redirectVerdict =
    redirectCount > 10 || redirectLimitHit
      ? 'red'
      : redirectCount > 4
        ? 'yellow'
        : 'green';
  const redirectScore = Math.min(100, redirectCount * 10);
  return (
    <View style={styles.container}>
      {providerVerdicts.map((provider) => {
        const reasons = Array.isArray(provider.reasons) ? provider.reasons : [];
        const mlRiskPercent =
          provider.provider === 'offline' && typeof provider.details?.mlRiskPercent === 'number'
            ? (provider.details.mlRiskPercent as number)
            : undefined;
        const localMatchLabel =
          provider.provider === 'offline' && typeof provider.details?.localMatchLabel === 'string'
            ? (provider.details.localMatchLabel as string)
            : undefined;
        return (
          <Pressable
            key={provider.provider}
            style={styles.row}
            onPress={() => {
              router.push({ pathname: '/provider/[id]', params: { id: provider.provider } });
            }}>
            <View style={[styles.dot, { backgroundColor: verdictColor(provider.verdict) }]} />
            <View style={{ flex: 1 }}>
              <Text style={[styles.title, { color: isDark ? '#e5e7eb' : '#111827' }]}>
                {providerNames[provider.provider]}
              </Text>
              <Text style={[styles.subtitle, { color: isDark ? '#cbd5e1' : '#4b5563' }]} numberOfLines={2}>
                {localMatchLabel ?? (mlRiskPercent !== undefined ? `ML риск: ${mlRiskPercent}%` : reasons[0] ?? 'Нет данных')}
              </Text>
            </View>
            <View style={[styles.score, { borderColor: verdictColor(provider.verdict) }]}>
              <Text style={[styles.scoreText, { color: verdictColor(provider.verdict) }]}>
                {provider.score}
              </Text>
            </View>
          </Pressable>
        );
      })}
      <Pressable
        style={styles.row}
        onPress={() => router.push({ pathname: '/provider/[id]', params: { id: 'redirects' } })}>
        <View style={[styles.dot, { backgroundColor: FlagColors[redirectVerdict as keyof typeof FlagColors] }]} />
        <View style={{ flex: 1 }}>
          <Text style={[styles.title, { color: isDark ? '#e5e7eb' : '#111827' }]}>Редиректы</Text>
          <Text style={[styles.subtitle, { color: isDark ? '#cbd5e1' : '#4b5563' }]}>
            {redirectCount} переходов
          </Text>
        </View>
        <View style={[styles.score, { borderColor: FlagColors[redirectVerdict as keyof typeof FlagColors] }]}>
          <Text style={[styles.scoreText, { color: FlagColors[redirectVerdict as keyof typeof FlagColors] }]}>
            {redirectScore}
          </Text>
        </View>
      </Pressable>
    </View>
  );
};

const styles = StyleSheet.create({
  container: {
    gap: 8,
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    paddingVertical: 6,
  },
  dot: {
    width: 10,
    height: 10,
    borderRadius: 5,
  },
  title: {
    fontSize: 14,
    fontWeight: '700',
    color: '#111827',
  },
  subtitle: {
    fontSize: 13,
    color: '#4b5563',
  },
  score: {
    borderWidth: 1,
    borderRadius: 10,
    paddingHorizontal: 10,
    paddingVertical: 4,
  },
  scoreText: {
    fontSize: 13,
    fontWeight: '700',
  },
});
