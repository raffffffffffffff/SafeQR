import React from 'react';
import { StyleSheet, Text, View } from 'react-native';

import { MlSafetyGauge } from '@/components/security/ml-safety-gauge';
import { RiskBadge } from '@/components/security/risk-badge';
import { RedirectChain } from '@/components/security/redirect-chain';
import { ProviderVerdicts } from '@/components/security/provider-verdicts';
import { OfflineFindings } from '@/components/security/offline-findings';
import { FlagColors } from '@/constants/security';
import { Colors } from '@/constants/theme';
import { useColorScheme } from '@/hooks/use-color-scheme';
import type { RiskAssessment } from '@/types/security';

type Props = {
  assessment: RiskAssessment;
};

export const AnalysisCard = ({ assessment }: Props) => {
  const colorScheme = useColorScheme();
  const isDark = colorScheme === 'dark';
  const accent = FlagColors[assessment.flag];
  const redirectChain = Array.isArray(assessment.redirectChain) ? assessment.redirectChain : [];
  const providerVerdicts = Array.isArray(assessment.providerVerdicts) ? assessment.providerVerdicts : [];
  const offlineProvider = providerVerdicts.find((provider) => provider.provider === 'offline');
  const mlRiskPercent =
    offlineProvider && typeof offlineProvider.details?.mlRiskPercent === 'number'
      ? (offlineProvider.details.mlRiskPercent as number)
      : undefined;
  return (
    <View
      style={[
        styles.card,
        {
          borderColor: accent,
          backgroundColor: isDark ? Colors.dark.background : '#fff',
        },
      ]}>
      <RiskBadge
        flag={assessment.flag}
        titleOverride={assessment.summary}
        descriptionOverride={assessment.flag === 'green' ? 'Домен в списке проверенных или угроз не найдено.' : undefined}
      />
      <View style={styles.summaryRow}>
        <View style={{ flex: 1 }}>
          <Text style={[styles.meta, { color: isDark ? '#cbd5e1' : '#475569' }]}>
            Score {assessment.score} • {assessment.durationMs ?? 0} ms • source: {assessment.source}
          </Text>
        </View>
        <View style={[styles.scorePill, { borderColor: accent }]}>
          <Text style={[styles.scoreText, { color: accent }]}>{assessment.score}</Text>
        </View>
      </View>

      {typeof mlRiskPercent === 'number' ? <MlSafetyGauge mlRiskPercent={mlRiskPercent} /> : null}

      <Section title="Редиректы" dark={isDark}>
        <RedirectChain redirects={redirectChain} />
      </Section>

      <Section title="Проверки" dark={isDark}>
        <ProviderVerdicts
          providerVerdicts={providerVerdicts}
          redirectCount={assessment.redirectTotal ?? redirectChain.length}
          redirectLimitHit={assessment.redirectTotal ? assessment.redirectTotal > 10 : false}
        />
      </Section>

      <Section title="Оффлайн эвристика" dark={isDark}>
        <OfflineFindings findings={assessment.offlineFindings} />
      </Section>
    </View>
  );
};

const Section = ({
  title,
  children,
  dark,
}: {
  title: string;
  children: React.ReactNode;
  dark?: boolean;
}) => (
  <View style={styles.section}>
    <Text style={[styles.sectionTitle, { color: dark ? '#e5e7eb' : '#111827' }]}>{title}</Text>
    {children}
  </View>
);

const styles = StyleSheet.create({
  card: {
    padding: 16,
    backgroundColor: '#fff',
    borderRadius: 18,
    borderWidth: 1,
    gap: 10,
    shadowColor: '#0f172a',
    shadowOpacity: 0.08,
    shadowRadius: 10,
    elevation: 3,
  },
  summaryRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
  },
  summary: {
    fontSize: 16,
    fontWeight: '700',
    color: '#0f172a',
  },
  meta: {
    fontSize: 13,
    color: '#475569',
    marginTop: 2,
  },
  scorePill: {
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 12,
    paddingVertical: 8,
  },
  scoreText: {
    fontWeight: '700',
    fontSize: 16,
  },
  section: {
    marginTop: 6,
    gap: 6,
  },
  sectionTitle: {
    fontSize: 14,
    fontWeight: '700',
    color: '#111827',
  },
  reason: {
    fontSize: 13,
    color: '#374151',
  },
});
