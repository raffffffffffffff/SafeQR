import React from 'react';
import { StyleSheet, Text, View } from 'react-native';

import { FlagColors } from '@/constants/security';
import type { RiskFlag } from '@/types/security';

type Props = {
  flag: RiskFlag;
  compact?: boolean;
  titleOverride?: string;
  descriptionOverride?: string;
};

export const RiskBadge = ({ flag, compact, titleOverride, descriptionOverride }: Props) => {
  const color = FlagColors[flag];
  const copy: Record<RiskFlag, { title: string; description: string }> = {
    green: {
      title: 'Ссылка безопасна',
      description: 'Домен в списке проверенных, опасные признаки не найдены.',
    },
    yellow: {
      title: 'Ссылка может быть опасной',
      description: 'Обнаружены подозрительные признаки. Проверьте перед переходом.',
    },
    red: {
      title: 'Ссылка опасная',
      description: 'Обнаружены явные угрозы или много редиректов.',
    },
  };

  return (
    <View style={[styles.badge, { backgroundColor: `${color}22`, borderColor: color }]}>
      <View style={[styles.dot, { backgroundColor: color }]} />
      <View style={{ flex: 1 }}>
        <Text style={[styles.title, { color }]}>{titleOverride ?? copy[flag].title}</Text>
        {!compact && <Text style={styles.subtitle}>{descriptionOverride ?? copy[flag].description}</Text>}
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  badge: {
    flexDirection: 'row',
    alignItems: 'center',
    borderRadius: 14,
    padding: 12,
    gap: 8,
    borderWidth: 1,
  },
  dot: {
    width: 12,
    height: 12,
    borderRadius: 6,
  },
  title: {
    fontSize: 16,
    fontWeight: '700',
  },
  subtitle: {
    fontSize: 13,
    color: '#4b5563',
  },
});
