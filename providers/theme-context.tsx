import React, { createContext, useContext, useMemo, useState } from 'react';
import { Appearance } from 'react-native';

type ThemeMode = 'system' | 'light' | 'dark';

type ThemeContextValue = {
  mode: ThemeMode;
  setMode: (mode: ThemeMode) => void;
  colorScheme: 'light' | 'dark';
};

const ThemeContext = createContext<ThemeContextValue | undefined>(undefined);

const getSystemScheme = () =>
  Appearance.getColorScheme() === 'dark' ? 'dark' : 'light';

const fallbackValue: ThemeContextValue = {
  mode: 'system',
  setMode: () => {},
  colorScheme: getSystemScheme(),
};

export const ThemeProviderCustom = ({ children }: { children: React.ReactNode }) => {
  const [mode, setMode] = useState<ThemeMode>('system');

  const colorScheme = useMemo(() => {
    if (mode === 'system') {
      return getSystemScheme();
    }
    return mode;
  }, [mode]);

  const value = useMemo(
    () => ({
      mode,
      setMode,
      colorScheme,
    }),
    [mode, colorScheme],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};

export const useThemeMode = () => {
  const ctx = useContext(ThemeContext);
  return ctx ?? fallbackValue;
};
