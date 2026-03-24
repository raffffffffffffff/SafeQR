import React, { createContext, useContext, useMemo, useState } from 'react';

import { defaultProviderConfig } from '@/constants/security';
import type { ProviderConfig, ScanRecord } from '@/types/security';

type ScanContextValue = {
  history: ScanRecord[];
  last?: ScanRecord;
  addRecord: (record: ScanRecord) => void;
  clearHistory: () => void;
  providerConfig: ProviderConfig;
  updateProviderConfig: (next: Partial<ProviderConfig>) => void;
};

const ScanContext = createContext<ScanContextValue | undefined>(undefined);

export const ScanProvider = ({ children }: { children: React.ReactNode }) => {
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [providerConfig, setProviderConfig] = useState<ProviderConfig>(defaultProviderConfig);
  const DUPLICATE_WINDOW_MS = 10000;

  const addRecord = (record: ScanRecord) => {
    setHistory((prev) => {
      const last = prev[0];
      if (last && last.url === record.url && Math.abs(record.scannedAt - last.scannedAt) < DUPLICATE_WINDOW_MS) {
        return prev;
      }
      return [record, ...prev].slice(0, 30);
    });
  };

  const clearHistory = () => setHistory([]);

  const updateProviderConfig = (next: Partial<ProviderConfig>) => {
    setProviderConfig((prev) => ({ ...prev, ...next }));
  };

  const value = useMemo(
    () => ({
      history,
      last: history[0],
      addRecord,
      clearHistory,
      providerConfig,
      updateProviderConfig,
    }),
    [history, providerConfig],
  );

  return <ScanContext.Provider value={value}>{children}</ScanContext.Provider>;
};

export const useScanContext = () => {
  const context = useContext(ScanContext);
  if (!context) {
    throw new Error('useScanContext must be used inside ScanProvider');
  }
  return context;
};
