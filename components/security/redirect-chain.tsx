import React from 'react';
import { ScrollView, StyleSheet, Text, View } from 'react-native';

import type { RedirectHop } from '@/types/security';
import { useColorScheme } from '@/hooks/use-color-scheme';

type Props = {
  redirects: RedirectHop[];
  stack?: boolean;
};

export const RedirectChain = ({ redirects, stack }: Props) => {
  const isDark = useColorScheme() === 'dark';
  if (!redirects.length) {
    return (
      <View style={[styles.empty, { backgroundColor: isDark ? '#0f172a' : '#f3f4f6' }]}>
        <Text style={[styles.emptyText, { color: isDark ? '#e5e7eb' : '#4b5563' }]}>
          Редиректы не обнаружены
        </Text>
      </View>
    );
  }

  const content = redirects.map((hop, index) => (
    <View
      key={`${hop.url}-${index}`}
      style={[
        styles.hop,
        stack ? styles.hopColumn : null,
        { borderColor: isDark ? '#334155' : '#e5e7eb' },
      ]}>
      <Text style={[styles.label, { color: isDark ? '#e5e7eb' : '#1f2937' }]}>
        {index === redirects.length - 1 ? 'Landing' : `U${index}`}
      </Text>
      <Text style={[styles.url, { color: isDark ? '#e5e7eb' : '#374151' }]} numberOfLines={stack ? 4 : 2}>
        {hop.url}
      </Text>
      {!stack && index < redirects.length - 1 && (
        <Text style={[styles.arrow, { color: isDark ? '#94a3b8' : '#9ca3af' }]}>→</Text>
      )}
    </View>
  ));

  if (stack) {
    return <View style={styles.columnContainer}>{content}</View>;
  }

  return (
    <ScrollView horizontal showsHorizontalScrollIndicator={false} style={styles.container}>
      {content}
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: {
    flexGrow: 0,
  },
  columnContainer: {
    gap: 10,
  },
  hop: {
    marginRight: 12,
    paddingRight: 12,
    borderRightWidth: 1,
    maxWidth: 200,
  },
  hopColumn: {
    marginRight: 0,
    paddingRight: 0,
    borderRightWidth: 0,
    borderBottomWidth: 1,
    paddingBottom: 8,
    borderColor: '#e5e7eb',
  },
  label: {
    fontSize: 12,
    fontWeight: '700',
    marginBottom: 4,
  },
  url: {
    fontSize: 13,
  },
  arrow: {
    position: 'absolute',
    right: -10,
    top: '45%',
  },
  empty: {
    padding: 10,
    borderRadius: 10,
  },
  emptyText: {
    fontSize: 13,
  },
});
