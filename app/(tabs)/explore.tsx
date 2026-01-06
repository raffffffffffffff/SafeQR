import React from 'react';
import { Pressable, ScrollView, StyleSheet, Switch, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import { RiskBadge } from '@/components/security/risk-badge';
import { Colors } from '@/constants/theme';
import { FlagColors } from '@/constants/security';
import { useColorScheme } from '@/hooks/use-color-scheme';
import { useScanContext } from '@/providers/scan-context';
import { useThemeMode } from '@/providers/theme-context';

const providerLabels = {
  safeBrowsing: 'Google Safe Browsing',
  virusTotal: 'VirusTotal',
  openPhish: 'OpenPhish',
  offline: 'Оффлайн проверка',
} as const;

export default function InsightsScreen() {
  const { history, clearHistory, providerConfig, updateProviderConfig } = useScanContext();
  const { mode, setMode } = useThemeMode();
  const colorScheme = useColorScheme();
  const isDark = colorScheme === 'dark';
  const palette = {
    bg: Colors[colorScheme].background,
    text: isDark ? '#e2e8f0' : '#0f172a',
    muted: isDark ? '#cbd5e1' : '#475569',
    card: isDark ? '#0f172a' : '#fff',
    border: isDark ? '#1f2937' : '#e2e8f0',
    badge: isDark ? '#1f2937' : '#f8fafc',
  };

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: palette.bg }} edges={['top']}>
      <ScrollView contentContainerStyle={[styles.container, { backgroundColor: palette.bg }]}>
        <View style={[styles.header, styles.maxWidth]}>
          <Text style={[styles.title, { color: palette.text }]}>Настройки</Text>
          <Text style={[styles.subtitle, { color: palette.muted }]}>
            Управляй провайдерами, смотри историю проверок, включай оффлайн-модуль.
          </Text>
        </View>

        <View
          style={[
            styles.card,
            styles.maxWidth,
            { backgroundColor: palette.card, borderColor: palette.border },
          ]}>
          <View style={styles.cardHeader}>
            <Text style={[styles.cardTitle, { color: palette.text }]}>Тема</Text>
            <Text style={[styles.cardSubtitle, { color: palette.muted }]}>Светлая / Тёмная / Системная</Text>
          </View>
          <View style={styles.themeRow}>
            {(['light', 'dark', 'system'] as const).map((variant) => (
              <Pressable
                key={variant}
                onPress={() => setMode(variant)}
                style={[
                  styles.themeButton,
                  {
                    backgroundColor: isDark ? '#111827' : '#f8fafc',
                    borderColor: palette.border,
                  },
                  mode === variant && {
                    backgroundColor: '#0fa958',
                    borderColor: '#0fa958',
                  },
                ]}>
                <Text
                  style={[
                    styles.label,
                    { color: palette.text },
                    mode === variant && { color: '#0b1727' },
                  ]}>
                  {variant === 'light' ? 'Светлая' : variant === 'dark' ? 'Тёмная' : 'Системная'}
                </Text>
              </Pressable>
            ))}
          </View>
        </View>

        <View
          style={[
            styles.card,
            styles.maxWidth,
            { backgroundColor: palette.card, borderColor: palette.border },
          ]}>
          <View style={styles.cardHeader}>
            <Text style={[styles.cardTitle, { color: palette.text }]}>Источники</Text>
            <Text style={[styles.cardSubtitle, { color: palette.muted }]}>
              Можно отключить, чтобы экономить лимиты API
            </Text>
          </View>
          {Object.entries(providerLabels).map(([key, label]) => (
            <View key={key} style={styles.row}>
              <View style={{ flex: 1 }}>
                <Text style={[styles.label, { color: palette.text }]}>{label}</Text>
                <Text style={[styles.muted, { color: palette.muted }]}>
                  {key === 'offline'
                    ? 'Омоглифы, подозрительные TLD, локальный whitelist'
                    : 'Запрос через backend-прокси (API ключи не на клиенте)'}
                </Text>
              </View>
              <Switch
                value={providerConfig[key as keyof typeof providerLabels]}
                onValueChange={(value) =>
                  updateProviderConfig({ [key]: value } as Record<string, boolean>)
                }
              />
            </View>
          ))}
        </View>

        <View
          style={[
            styles.card,
            styles.maxWidth,
            { backgroundColor: palette.card, borderColor: palette.border },
          ]}>
          <View style={styles.cardHeader}>
            <Text style={[styles.cardTitle, { color: palette.text }]}>История</Text>
            <Pressable style={styles.clearButton} onPress={clearHistory}>
              <Text style={styles.clearText}>Очистить</Text>
            </Pressable>
          </View>
          {history.length === 0 ? (
            <Text style={[styles.muted, { color: palette.muted }]}>Истории пока нет. Просканируйте QR.</Text>
          ) : (
            history.map((item) => (
              <View key={item.id} style={styles.historyItem}>
                <RiskBadge flag={item.assessment.flag} compact />
                <Text style={[styles.url, { color: palette.text }]} numberOfLines={1}>
                  {item.url}
                </Text>
                <Text style={[styles.meta, { color: palette.muted }]}>
                  {new Date(item.scannedAt).toLocaleTimeString()} • {item.assessment.durationMs ?? 0}{' '}
                  ms
                </Text>
              </View>
            ))
          )}
        </View>

        <View
          style={[
            styles.card,
            styles.guidelines,
            styles.maxWidth,
            { backgroundColor: palette.card, borderColor: palette.border },
          ]}>
          <Text style={[styles.cardTitle, { color: palette.text }]}>Политики</Text>
          <Text style={[styles.bullet, { color: palette.text }]}>• RED: блокируем переход, показываем причину</Text>
          <Text style={[styles.bullet, { color: palette.text }]}>• YELLOW: спрашиваем подтверждение</Text>
          <Text style={[styles.bullet, { color: palette.text }]}>• GREEN: можно переходить</Text>
          <Text style={[styles.muted, { color: palette.muted }]}>
            API ключи: держим только на backend (FastAPI/Node). Клиент шлет URL в прокси, а результат
            кешируется.
          </Text>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: {
    padding: 16,
    gap: 16,
    paddingBottom: 32,
    alignItems: 'center',
  },
  maxWidth: {
    width: '100%',
    maxWidth: 520,
  },
  header: {
    gap: 8,
  },
  title: {
    fontSize: 24,
    fontWeight: '800',
  },
  subtitle: {
    fontSize: 14,
  },
  card: {
    backgroundColor: '#fff',
    borderRadius: 16,
    padding: 14,
    gap: 10,
    borderWidth: 1,
    borderColor: '#e2e8f0',
    shadowColor: '#0f172a',
    shadowOpacity: 0.06,
    shadowRadius: 6,
    elevation: 2,
  },
  cardHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  cardTitle: {
    fontSize: 16,
    fontWeight: '800',
  },
  cardSubtitle: {
    fontSize: 12,
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    paddingVertical: 8,
  },
  themeRow: {
    flexDirection: 'row',
    gap: 10,
  },
  themeButton: {
    flex: 1,
    paddingVertical: 10,
    borderRadius: 10,
    borderWidth: 1,
    alignItems: 'center',
  },
  label: {
    fontSize: 14,
    fontWeight: '700',
    color: '#0f172a',
  },
  muted: {
    color: '#475569',
    fontSize: 13,
  },
  historyItem: {
    gap: 6,
    paddingVertical: 6,
    borderBottomWidth: 1,
    borderColor: '#e2e8f0',
  },
  url: {
    fontSize: 14,
    color: '#111827',
  },
  meta: {
    color: '#475569',
    fontSize: 12,
  },
  clearButton: {
    paddingHorizontal: 12,
    paddingVertical: 6,
    backgroundColor: `${FlagColors.red}11`,
    borderRadius: 10,
  },
  clearText: {
    color: FlagColors.red,
    fontWeight: '700',
  },
  bullet: {
    fontSize: 13,
    color: '#0f172a',
  },
  guidelines: {
    borderColor: '#c7d2fe',
    backgroundColor: '#f8fafc',
  },
});
