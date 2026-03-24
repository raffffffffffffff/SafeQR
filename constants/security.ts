import { ProviderConfig, RiskFlag } from '@/types/security';

export const FlagColors: Record<RiskFlag, string> = {
  green: '#0fa958',
  yellow: '#f7b731',
  red: '#e5484d',
};

export const FlagCopy: Record<
  RiskFlag,
  {
    title: string;
    description: string;
  }
> = {
  green: {
    title: 'Green flag',
    description: 'Источник выглядит безопасно. Можно продолжать.',
  },
  yellow: {
    title: 'Yellow flag',
    description: 'Обнаружены нетипичные признаки. Проверьте вручную перед переходом.',
  },
  red: {
    title: 'Red flag',
    description: 'Ссылка заблокирована: обнаружены фишинговые признаки или стоп-лист.',
  },
};

export const defaultProviderConfig: ProviderConfig = {
  safeBrowsing: true,
  virusTotal: true,
  openPhish: true,
  offline: true,
};

export const suspiciousTlds = [
  'zip',
  'mov',
  'click',
  'link',
  'top',
  'xyz',
  'gq',
  'tk',
  'cf',
  'ml',
  'icu',
  'sbs',
  'vip',
  'cc',
];
