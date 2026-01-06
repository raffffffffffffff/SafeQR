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

  const addRecord = (record: ScanRecord) => {
    setHistory((prev) => [record, ...prev].slice(0, 30));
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
