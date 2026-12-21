import {
  LayoutDashboard,
  Network,
  MonitorSmartphone,
  Activity,
  GitFork,
  Globe2,
  ChartNoAxesCombined,
  ShieldAlert,
  Fingerprint,
  ListChecks,
  BrainCircuit,
  FolderClock,
  FileChartColumn,
  Radio,
  Settings,
  Info,
  type LucideIcon,
} from 'lucide-react'
type Section = { en: string; vi: string; items: [string, string, string, LucideIcon][] }
export const sections: Section[] = [
  {
    en: 'Overview',
    vi: 'Tổng quan',
    items: [
      ['/', 'Dashboard', 'Bảng điều khiển', LayoutDashboard],
      ['/map', 'Network map', 'Bản đồ mạng', Network],
    ],
  },
  {
    en: 'Monitoring',
    vi: 'Giám sát',
    items: [
      ['/devices', 'Devices', 'Thiết bị', MonitorSmartphone],
      ['/traffic', 'Live traffic', 'Lưu lượng', Activity],
      ['/flows', 'Network flows', 'Luồng mạng', GitFork],
      ['/dns', 'DNS analytics', 'Phân tích DNS', Globe2],
      ['/behavior', 'Behavior analytics', 'Phân tích hành vi', ChartNoAxesCombined],
    ],
  },
  {
    en: 'Security',
    vi: 'Bảo mật',
    items: [
      ['/alerts', 'Alerts', 'Cảnh báo', ShieldAlert],
      ['/intelligence', 'Threat intelligence', 'Chỉ báo đe dọa', Fingerprint],
      ['/rules', 'Detection rules', 'Luật phát hiện', ListChecks],
      ['/ai', 'AI Center', 'Trung tâm AI', BrainCircuit],
    ],
  },
  {
    en: 'Workspace',
    vi: 'Không gian làm việc',
    items: [
      ['/captures', 'Captures', 'Phiên phân tích', FolderClock],
      ['/reports', 'Reports', 'Báo cáo', FileChartColumn],
      ['/sensors', 'Sensors', 'Cảm biến', Radio],
    ],
  },
  {
    en: 'System',
    vi: 'Hệ thống',
    items: [
      ['/settings', 'Settings', 'Cài đặt', Settings],
      ['/about', 'About', 'Giới thiệu', Info],
    ],
  },
]
