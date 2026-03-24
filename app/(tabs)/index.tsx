import { CameraView, type BarcodeScanningResult, scanFromURLAsync, useCameraPermissions } from 'expo-camera';
import * as ImagePicker from 'expo-image-picker';
import React, { useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
  Alert,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import { AnalysisCard } from '@/components/security/analysis-card';
import { Colors } from '@/constants/theme';
import { FlagColors } from '@/constants/security';
import { useColorScheme } from '@/hooks/use-color-scheme';
import { useScanContext } from '@/providers/scan-context';
import { checkUrl } from '@/services/check-service';
import type { ScanRecord } from '@/types/security';

export default function ScanScreen() {
  const colorScheme = useColorScheme();
  const isDark = colorScheme === 'dark';
  const palette = {
    bg: Colors[colorScheme].background,
    text: isDark ? '#e5e7eb' : '#0f172a',
    muted: isDark ? '#cbd5e1' : '#475569',
    surface: isDark ? '#0b1727' : '#0b1727',
    surfaceAlt: isDark ? '#0f172a' : '#fff',
    border: isDark ? '#1f2937' : '#e2e8f0',
  };
  const { addRecord, last, providerConfig } = useScanContext();
  const [permission, requestPermission] = useCameraPermissions();
  const [inputUrl, setInputUrl] = useState('');
  const [inputSource, setInputSource] = useState<'manual' | 'scan'>('manual');
  const [checking, setChecking] = useState(false);
  const [status, setStatus] = useState('Сканер готов');
  const [error, setError] = useState('');
  const [record, setRecord] = useState<ScanRecord | undefined>(last);
  const [autoOpenedId, setAutoOpenedId] = useState<string | undefined>();
  const [scanEnabled, setScanEnabled] = useState(false);
  const lastScanRef = useRef<{ data: string; at: number } | null>(null);
  const SCAN_DEBOUNCE_MS = 5000;

  useEffect(() => {
    if (!permission) {
      requestPermission();
    }
  }, [permission, requestPermission]);

  const handleScan = async (data: string) => {
    if (checking) return;
    await runCheck(data);
  };

  const handleInputChange = (value: string) => {
    setInputUrl(value);
    setInputSource('manual');
  };

  const onBarcodeScanned = ({ data }: BarcodeScanningResult) => {
    if (!scanEnabled || checking) return;
    const trimmed = data.trim();
    if (!trimmed) return;
    const now = Date.now();
    if (lastScanRef.current?.data === trimmed && now - lastScanRef.current.at < SCAN_DEBOUNCE_MS) {
      return;
    }
    lastScanRef.current = { data: trimmed, at: now };
    setScanEnabled(false);
    setInputSource('scan');
    setStatus('Проверяю URL...');
    handleScan(trimmed);
  };

  const runCheck = async (value: string) => {
    const target = value.trim();
    if (!target) return;

    setScanEnabled(false);
    setChecking(true);
    setError('');
    setStatus('Проверка ссылки...');
    try {
      const result = await checkUrl(target, { config: providerConfig, forceRefresh: true });
      setRecord(result);
      addRecord(result);
      setStatus('Готово');
      setInputUrl(result.url);
    } catch (err) {
      const message = err instanceof Error && err.message ? err.message : 'Не удалось проверить ссылку. Попробуйте еще раз.';
      setError(message);
      setStatus('Ошибка проверки');
    } finally {
      setChecking(false);
    }
  };

  const requestCam = async () => {
    if (!permission?.granted) {
      await requestPermission();
    }
  };

  const handleScanPress = () => {
    if (checking) return;
    const trimmed = inputUrl.trim();
    if (trimmed && inputSource === 'manual') {
      setScanEnabled(false);
      runCheck(trimmed);
      return;
    }
    if (!permission?.granted) {
      requestCam();
      setStatus('Нет доступа к камере');
      return;
    }
    if (scanEnabled) {
      setScanEnabled(false);
      setStatus('Сканер готов');
      return;
    }
    lastScanRef.current = null;
    setError('');
    setStatus('Наведите камеру на QR');
    setScanEnabled(true);
  };

  const handleManualOpen = () => {
    if (!record) return;
    if (record.assessment.flag === 'red') {
      setError('Ссылка заблокирована: переход запрещён');
      return;
    }
    if (record.assessment.flag === 'yellow') {
      Alert.alert(
        'Подтверждение',
        'Обнаружены подозрительные признаки. Перейти по ссылке?',
        [
          { text: 'Отмена', style: 'cancel' },
          {
            text: 'Перейти',
            style: 'default',
            onPress: () => Linking.openURL(record.url).catch(() => setError('Не удалось открыть ссылку')),
          },
        ],
      );
      return;
    }
    Linking.openURL(record.url).catch(() => setError('Не удалось открыть ссылку'));
  };

  const handlePickImage = async () => {
    if (checking) return;
    setError('');
    setStatus('Сканирую изображение...');
    setChecking(true);
    setScanEnabled(false);
    try {
      const permission = await ImagePicker.requestMediaLibraryPermissionsAsync();
      if (!permission.granted) {
        setError('Нужен доступ к фото, чтобы найти QR-код на изображении.');
        setStatus('Сканер готов');
        return;
      }
      const result = await ImagePicker.launchImageLibraryAsync({
        mediaTypes: ['images'],
        allowsEditing: false,
        quality: 1,
      });
      if (result.canceled) {
        setStatus('Сканер готов');
        return;
      }
      const uri = result.assets?.[0]?.uri;
      if (!uri) {
        setError('Не удалось загрузить изображение.');
        setStatus('Сканер готов');
        return;
      }
      const codes = await scanFromURLAsync(uri, ['qr']);
      if (!codes.length) {
        setError('QR-код не найден на изображении.');
        setStatus('Сканер готов');
        return;
      }
      setInputSource('scan');
      setChecking(false);
      await runCheck(codes[0].data);
    } catch {
      setError('Не удалось обработать изображение.');
      setStatus('Ошибка проверки');
    } finally {
      setChecking(false);
    }
  };

  useEffect(() => {
    if (record && record.assessment.flag === 'green' && record.id !== autoOpenedId) {
      setAutoOpenedId(record.id);
      Linking.openURL(record.url).catch(() => {
        setError('Не удалось открыть ссылку автоматически');
      });
    }
  }, [record, autoOpenedId]);

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: palette.bg }} edges={['top']}>
      <ScrollView contentContainerStyle={[styles.container, { backgroundColor: palette.bg }]}>
        <View style={[styles.header, styles.maxWidth]}>
          <Text style={[styles.title, { color: palette.text }]}>SafeQR</Text>
        </View>

        <View
          style={[
            styles.scannerCard,
            styles.maxWidth,
            { backgroundColor: palette.surface, borderColor: palette.border, borderWidth: 1 },
          ]}>
          <View style={styles.scannerHeader}>
            <Text style={styles.scannerTitle}>QR-сканер</Text>
            <Text style={styles.status}>{status}</Text>
          </View>

          {permission?.granted ? (
            <View style={styles.scannerBox}>
              <CameraView
                style={StyleSheet.absoluteFillObject}
                facing="back"
                barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
                onBarcodeScanned={scanEnabled && !checking ? onBarcodeScanned : undefined}
              />
              {scanEnabled ? (
                <View style={styles.overlay}>
                  <Text style={styles.overlayText}>Наведи камеру на QR</Text>
                </View>
              ) : null}
            </View>
          ) : (
            <View style={styles.permissionBlock}>
              <Text style={styles.permissionText}>Нет доступа к камере</Text>
              <Pressable style={styles.primaryButton} onPress={requestCam}>
                <Text style={styles.buttonLabel}>Разрешить доступ</Text>
              </Pressable>
            </View>
          )}

          <View style={styles.inputRow}>
            <TextInput
              value={inputUrl}
              onChangeText={handleInputChange}
              placeholder="Вставьте ссылку для проверки"
              placeholderTextColor={isDark ? '#94a3b8' : '#64748b'}
              style={[
                styles.input,
                {
                  backgroundColor: isDark ? '#111827' : '#ffffff',
                  color: isDark ? '#e5e7eb' : '#0f172a',
                  borderColor: palette.border,
                },
              ]}
              autoCapitalize="none"
            />
            <Pressable
              style={[styles.primaryButton, { backgroundColor: FlagColors.yellow }]}
              onPress={handleScanPress}
              disabled={checking}>
              <Text style={styles.buttonLabel}>{checking ? 'Проверяю...' : 'Проверить'}</Text>
            </Pressable>
          </View>
          <Pressable
            style={[
              styles.secondaryButton,
              { borderColor: palette.border, backgroundColor: isDark ? '#0f172a' : '#ffffff' },
            ]}
            onPress={handlePickImage}
            disabled={checking}>
            <Text style={[styles.secondaryLabel, { color: palette.text }]}>Загрузить фото QR</Text>
          </Pressable>
          {error ? <Text style={styles.error}>{error}</Text> : null}
          {checking && (
            <View style={styles.loadingRow}>
              <ActivityIndicator color={FlagColors.yellow} />
              <Text style={styles.status}>Запросы к SafeBrowsing, VT, OpenPhish...</Text>
            </View>
          )}
        </View>

        {record ? (
          <View style={styles.maxWidth}>
            <AnalysisCard assessment={record.assessment} />
          </View>
        ) : (
          <View
            style={[
              styles.placeholder,
              styles.maxWidth,
              { backgroundColor: palette.surfaceAlt, borderColor: palette.border },
            ]}>
            <Text style={[styles.placeholderText, { color: palette.muted }]}>
              Сканируйте QR-код или вставьте ссылку — покажем редиректы и риск-скор.
            </Text>
          </View>
        )}

        {record ? (
          <View style={[styles.actions, styles.maxWidth]}>
            <Pressable
              disabled={record.assessment.flag === 'red'}
              style={[
                styles.primaryButton,
                record.assessment.flag === 'green'
                  ? null
                  : record.assessment.flag === 'yellow'
                    ? { backgroundColor: '#f59e0b' }
                    : { backgroundColor: '#9ca3af' },
              ]}
              onPress={handleManualOpen}>
              <Text style={styles.buttonLabel}>
                {record.assessment.flag === 'yellow'
                  ? 'Перейти с подтверждением'
                  : record.assessment.flag === 'red'
                    ? 'Блокировано'
                    : 'Перейти по ссылке'}
              </Text>
            </Pressable>
          </View>
        ) : null}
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
    fontSize: 28,
    fontWeight: '800',
    color: '#0f172a',
  },
  subtitle: {
    fontSize: 15,
    color: '#475569',
  },
  scannerCard: {
    backgroundColor: '#0b1727',
    borderRadius: 18,
    padding: 14,
    gap: 10,
    borderWidth: 1,
  },
  scannerHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  scannerTitle: {
    color: '#e2e8f0',
    fontWeight: '700',
    fontSize: 16,
  },
  status: {
    color: '#cbd5e1',
    fontSize: 12,
  },
  scannerBox: {
    height: 240,
    borderRadius: 14,
    overflow: 'hidden',
    backgroundColor: '#111827',
  },
  overlay: {
    position: 'absolute',
    bottom: 10,
    alignSelf: 'center',
    paddingHorizontal: 12,
    paddingVertical: 6,
    backgroundColor: '#0f172a',
    borderRadius: 10,
  },
  overlayText: {
    color: '#e2e8f0',
  },
  permissionBlock: {
    height: 220,
    borderRadius: 14,
    borderWidth: 1,
    borderColor: '#1f2937',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 10,
  },
  permissionText: {
    color: '#e2e8f0',
    fontSize: 13,
  },
  inputRow: {
    flexDirection: 'row',
    gap: 10,
  },
  input: {
    flex: 1,
    padding: 12,
    borderRadius: 12,
    borderWidth: 1,
  },
  primaryButton: {
    paddingHorizontal: 16,
    borderRadius: 12,
    backgroundColor: '#0fa958',
    alignItems: 'center',
    justifyContent: 'center',
  },
  secondaryButton: {
    borderRadius: 12,
    paddingVertical: 10,
    alignItems: 'center',
    borderWidth: 1,
  },
  buttonLabel: {
    color: '#0b1727',
    fontWeight: '700',
  },
  secondaryLabel: {
    fontWeight: '700',
  },
  error: {
    color: '#f87171',
    marginTop: 4,
  },
  loadingRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  placeholder: {
    padding: 16,
    borderRadius: 16,
    gap: 8,
    borderWidth: 1,
  },
  placeholderText: {
    fontSize: 13,
  },
  actions: {
    width: '100%',
    alignItems: 'center',
  },
});
