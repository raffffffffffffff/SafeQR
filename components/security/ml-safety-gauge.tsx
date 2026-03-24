import React, { useEffect, useMemo, useRef } from 'react';
import { Animated, Easing, StyleSheet, Text, View } from 'react-native';

import { useColorScheme } from '@/hooks/use-color-scheme';

type Props = {
  mlRiskPercent: number;
};

const clampPercent = (value: number) => Math.max(0, Math.min(100, Math.round(value)));

export const MlSafetyGauge = ({ mlRiskPercent }: Props) => {
  const isDark = useColorScheme() === 'dark';
  const risk = clampPercent(mlRiskPercent);
  const safety = clampPercent(100 - risk);
  const progress = useRef(new Animated.Value(0)).current;

  const tone = useMemo(() => {
    if (safety >= 75) {
      return {
        fill: '#0fa958',
        label: 'ML считает сайт безопасным',
      };
    }
    if (safety >= 45) {
      return {
        fill: '#f7b731',
        label: 'ML видит умеренный риск',
      };
    }
    return {
      fill: '#e5484d',
      label: 'ML видит высокий риск',
    };
  }, [safety]);

  useEffect(() => {
    progress.setValue(0);
    Animated.timing(progress, {
      toValue: safety / 100,
      duration: 900,
      easing: Easing.out(Easing.cubic),
      useNativeDriver: false,
    }).start();
  }, [progress, safety]);

  const width = progress.interpolate({
    inputRange: [0, 1],
    outputRange: ['0%', '100%'],
  });

  return (
    <View
      style={[
        styles.card,
        {
          backgroundColor: isDark ? '#0b1320' : '#f8fafc',
          borderColor: isDark ? '#1f2937' : '#e2e8f0',
        },
      ]}>
      <Text style={[styles.title, { color: isDark ? '#e5e7eb' : '#0f172a' }]}>ML-оценка безопасности</Text>
      <Text style={[styles.subtitle, { color: isDark ? '#cbd5e1' : '#475569' }]}>{tone.label}</Text>

      <View style={[styles.track, { backgroundColor: isDark ? '#1f2937' : '#e2e8f0' }]}>
        <Animated.View style={[styles.fill, { width, backgroundColor: tone.fill }]} />
      </View>

      <View style={styles.footer}>
        <Text style={[styles.percent, { color: tone.fill }]}>{safety}%</Text>
        <Text style={[styles.meta, { color: isDark ? '#cbd5e1' : '#64748b' }]}>безопасность по ML</Text>
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  card: {
    borderWidth: 1,
    borderRadius: 14,
    padding: 12,
    gap: 8,
  },
  title: {
    fontSize: 14,
    fontWeight: '800',
  },
  subtitle: {
    fontSize: 12,
  },
  track: {
    width: '100%',
    height: 10,
    borderRadius: 999,
    overflow: 'hidden',
  },
  fill: {
    height: '100%',
    borderRadius: 999,
  },
  footer: {
    flexDirection: 'row',
    alignItems: 'baseline',
    gap: 8,
  },
  percent: {
    fontSize: 26,
    fontWeight: '800',
  },
  meta: {
    fontSize: 12,
    fontWeight: '600',
  },
});

