import { useThemeMode } from '@/providers/theme-context';

export const useColorScheme = () => {
  const { colorScheme } = useThemeMode();
  return colorScheme;
};
