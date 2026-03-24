import React from 'react';
import { StyleSheet, Text, View } from 'react-native';

import type { OfflineFinding } from '@/types/security';
import { useColorScheme } from '@/hooks/use-color-scheme';

type Props = {
  findings: OfflineFinding[];
};

export const OfflineFindings = ({ findings }: Props) => {
  const isDark = useColorScheme() === 'dark';
  if (!findings.length) {
    return (
      <View style={[styles.empty, { backgroundColor: isDark ? '#052e16' : '#f0fdf4' }]}>
        <Text style={[styles.emptyText, { color: isDark ? '#bbf7d0' : '#166534' }]}>
          Оффлайн-проверка: отклонений нет
        </Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      {findings.map((finding, index) => (
        <View key={`${finding.kind}-${index}`} style={styles.row}>
          <Text
            style={[
              styles.tag,
              {
                backgroundColor: isDark ? '#1e293b' : '#eef2ff',
                color: isDark ? '#bfdbfe' : '#3730a3',
              },
            ]}>
            {finding.kind}
          </Text>
          <Text style={[styles.detail, { color: isDark ? '#e5e7eb' : '#1f2937' }]}>
            {finding.detail}
          </Text>
          <Text
            style={[
              styles.score,
              { color: finding.score < 0 ? (isDark ? '#86efac' : '#16a34a') : isDark ? '#fca5a5' : '#ef4444' },
            ]}>
            {finding.score > 0 ? '+' : ''}
            {finding.score}
          </Text>
        </View>
      ))}
    </View>
  );
};

const styles = StyleSheet.create({
  container: {
    gap: 6,
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    paddingVertical: 4,
  },
  tag: {
    fontSize: 12,
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 8,
  },
  detail: {
    flex: 1,
    fontSize: 13,
  },
  score: {
    fontSize: 12,
    fontWeight: '700',
  },
  empty: {
    padding: 10,
    borderRadius: 12,
  },
  emptyText: {
    color: '#166534',
  },
});
