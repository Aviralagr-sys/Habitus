import React, { useState, useRef, useEffect } from 'react';
import type { DashboardView } from '../../types/telemetry';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { useTheme } from '../../hooks/useTheme';
import { StatusDot } from '../common/StatusDot';
import { recentThreats, seriousFindings } from '../../utils/status';
import {
  ChevronDown,
  RefreshCw,
  Sun,
  Moon,
  KeyRound,
  Pause,
  Play,
  Menu,
  X,
} from 'lucide-react';

interface AppHeaderProps {
  currentView: DashboardView;
  onSelectView: (view: DashboardView) => void;
}

export const AppHeader: React.FC<AppHeaderProps> = ({ currentView, onSelectView }) => {
  const {
    devices,
    selectedDevice,
    setSelectedDevice,
    latestTelemetry,
    advisories,
    threats,
    security,
    loading,
    refresh,
    autoRefresh,
    setAutoRefresh,
  } = useTelemetry();

  const { isAuthenticated } = useAuth();
  const { theme, toggleTheme } = useTheme();

  const [deviceDropdownOpen, setDeviceDropdownOpen] = useState(false);
  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const deviceRef = useRef<HTMLDivElement>(null);
  const moreRef = useRef<HTMLDivElement>(null);

  // Close popups on click outside
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (deviceRef.current && !deviceRef.current.contains(e.target as Node)) {
        setDeviceDropdownOpen(false);
      }
      if (moreRef.current && !moreRef.current.contains(e.target as Node)) {
        setMoreMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const isOnline =
    latestTelemetry?.status === 'online' ||
    (activeDevice?.last_sample && Date.now() - new Date(activeDevice.last_sample).getTime() < 120000);

  const navItems: { id: DashboardView; label: string }[] = [
    { id: 'command', label: 'Command centre' },
    { id: 'overview', label: 'Overview' },
    { id: 'alerts', label: 'Alerts' },
    { id: 'activity', label: 'Activity' },
    { id: 'security', label: 'Security' },
    { id: 'device_explorer', label: 'Devices' },
  ];

  const secondaryNavItems: { id: DashboardView; label: string }[] = [
    { id: 'metrics', label: 'Metrics' },
    { id: 'timeline', label: 'Timeline' },
    { id: 'logs', label: 'Logs' },
    { id: 'analytics', label: 'Anomaly analytics' },
    { id: 'events', label: 'Events & labels' },
    { id: 'settings', label: 'Settings' },
    { id: 'auth', label: 'Account' },
    { id: 'about', label: 'About' },
  ];

  const liveThreats = recentThreats(threats).length;
  const alertCount = advisories.length + liveThreats;
  const securityOpen = seriousFindings(security).length;
  const alertIsSevere = liveThreats > 0 || advisories.some((a) => a.level === 'crit');

  const isMoreActive = secondaryNavItems.some((item) => item.id === currentView);

  return (
    <>
      <header
        className="fixed top-0 left-0 right-0 z-40 flex items-center justify-between gap-4 px-[clamp(16px,3vw,40px)] py-[calc(14px+env(safe-area-inset-top,0px))] transition-colors"
        style={{
          background: 'linear-gradient(to bottom, var(--bg) 0%, color-mix(in srgb, var(--bg) 85%, transparent) 75%, transparent 100%)',
        }}
      >
        {/* Brand / Logo */}
        <button
          onClick={() => onSelectView('command')}
          className="flex items-center gap-2.5 font-medium text-[17px] text-[var(--tx)] tracking-[-0.01em] sora no-underline cursor-pointer bg-transparent border-none p-0"
        >
          <svg
            width="30"
            height="30"
            viewBox="0 0 30 30"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            aria-hidden="true"
          >
            <circle cx="15" cy="15" r="13" />
            <path d="M10 8.5v13M20 8.5v13" strokeLinecap="round" />
            <path d="M10 15h2.5l1.5-3.5 2 7 1.5-3.5H20" strokeLinecap="round" strokeLinejoin="round" stroke="var(--st)" />
          </svg>
          <span className="hidden sm:inline">Habitus</span>
        </button>

        {/* Center Pill Nav (Desktop) */}
        <nav
          className="hidden min-[1120px]:flex items-center gap-1.5 p-1 border border-[var(--ln)] rounded-full bg-[var(--gl)] backdrop-blur-[14px]"
          aria-label="Main navigation"
        >
          {navItems.map((item) => {
            const isActive = currentView === item.id;

            return (
              <button
                key={item.id}
                onClick={() => onSelectView(item.id)}
                className={`px-3 py-1.5 rounded-full text-sm font-medium whitespace-nowrap transition-all duration-200 cursor-pointer border-none ${
                  isActive
                    ? 'bg-[var(--tx)] text-[var(--bg)] shadow-xs'
                    : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
                }`}
                aria-current={isActive ? 'page' : undefined}
              >
                {item.label}
                {item.id === 'security' && securityOpen > 0 && (
                  <span
                    className="ml-1.5 inline-flex min-w-5 h-5 px-1.5 items-center justify-center rounded-full text-[11px] font-semibold tabular-nums"
                    style={{ background: 'var(--rest)', color: '#10131f' }}
                    aria-label={`${securityOpen} serious findings`}
                  >
                    {securityOpen}
                  </span>
                )}
                {item.id === 'alerts' && alertCount > 0 && (
                  <span
                    className="ml-1.5 inline-flex min-w-5 h-5 px-1.5 items-center justify-center rounded-full text-[11px] font-semibold tabular-nums"
                    style={{ background: alertIsSevere ? 'var(--rest)' : 'var(--amb)', color: '#10131f' }}
                    aria-label={`${alertCount} open`}
                  >
                    {alertCount}
                  </span>
                )}
              </button>
            );
          })}

          {/* More menu dropdown */}
          <div className="relative" ref={moreRef}>
            <button
              onClick={() => setMoreMenuOpen(!moreMenuOpen)}
              className={`px-2.5 py-1.5 rounded-full text-sm font-medium whitespace-nowrap transition-all duration-200 cursor-pointer border-none flex items-center gap-1 ${
                isMoreActive
                  ? 'bg-[var(--tx)] text-[var(--bg)]'
                  : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
              }`}
              aria-expanded={moreMenuOpen}
              aria-label="More navigation items"
            >
              <span>More</span>
              <ChevronDown className={`w-3.5 h-3.5 transition-transform ${moreMenuOpen ? 'rotate-180' : ''}`} />
            </button>

            {moreMenuOpen && (
              <div className="absolute top-full right-0 mt-2 w-48 p-1.5 border border-[var(--ln)] rounded-2xl bg-[var(--gl)] backdrop-blur-2xl shadow-xl flex flex-col gap-1 z-50">
                {secondaryNavItems.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => {
                      onSelectView(item.id);
                      setMoreMenuOpen(false);
                    }}
                    className={`px-3 py-2 rounded-xl text-left text-sm transition-colors border-none cursor-pointer ${
                      currentView === item.id
                        ? 'bg-[var(--tx)] text-[var(--bg)] font-medium'
                        : 'text-[var(--tx)] bg-transparent hover:bg-[var(--ln)]'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            )}
          </div>
        </nav>

        {/* Right Tools Controls */}
        <div className="flex items-center gap-2">
          {/* Host Selector Pill */}
          <div className="relative" ref={deviceRef}>
            <button
              onClick={() => setDeviceDropdownOpen(!deviceDropdownOpen)}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-full border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-[14px] text-[var(--tx)] text-sm font-medium hover:-translate-y-0.5 transition-all cursor-pointer"
              aria-label="Switch active host"
              aria-expanded={deviceDropdownOpen}
            >
              <StatusDot status={isOnline ? 'online' : 'offline'} size={7} />
              <span className="max-w-[92px] sm:max-w-[130px] truncate">{activeDevice?.device_id || 'No device'}</span>
              <ChevronDown className={`w-3.5 h-3.5 text-[var(--mu)] transition-transform ${deviceDropdownOpen ? 'rotate-180' : ''}`} />
            </button>

            {deviceDropdownOpen && (
              <div className="absolute top-full right-0 mt-2 w-64 p-2 border border-[var(--ln)] rounded-2xl bg-[var(--gl)] backdrop-blur-2xl shadow-xl flex flex-col gap-1 z-50">
                <div className="px-3 py-1.5 text-xs text-[var(--mu)] border-b border-[var(--ln)]">
                  Devices ({devices.length})
                </div>
                {devices.map((d) => (
                  <button
                    key={d.device_id}
                    onClick={() => {
                      setSelectedDevice(d.device_id);
                      setDeviceDropdownOpen(false);
                    }}
                    className={`flex items-center justify-between px-3 py-2 rounded-xl text-left text-sm transition-colors border-none cursor-pointer ${
                      d.device_id === activeDevice?.device_id
                        ? 'bg-[var(--tx)] text-[var(--bg)] font-medium'
                        : 'text-[var(--tx)] bg-transparent hover:bg-[var(--ln)]'
                    }`}
                  >
                    <span className="truncate">{d.device_id}</span>
                    <span className="text-xs opacity-75">{d.info?.os || 'Host'}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Auto-Refresh Toggle Pill */}
          <button
            onClick={() => setAutoRefresh(!autoRefresh)}
            title={autoRefresh ? 'Live updates every 15 s (Click to pause)' : 'Updates paused (Click to resume)'}
            className={`hidden xl:inline-flex items-center gap-2 px-3 py-2 rounded-full border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-[14px] text-xs font-normal whitespace-nowrap text-[var(--mu)] hover:text-[var(--tx)] hover:-translate-y-0.5 transition-all cursor-pointer`}
          >
            {autoRefresh ? (
              <>
                <span className="w-2 h-2 rounded-full bg-[var(--sig)] animate-ping" />
                <span>15 s</span>
                <Pause className="w-3 h-3 text-[var(--mu)]" />
              </>
            ) : (
              <>
                <span className="w-2 h-2 rounded-full bg-[var(--amb)]" />
                <span>Paused</span>
                <Play className="w-3 h-3 text-[var(--mu)]" />
              </>
            )}
          </button>

          {/* Manual Refresh Button */}
          <button
            onClick={() => void refresh()}
            aria-label="Refresh telemetry now"
            className="hidden sm:flex w-9 h-9 rounded-full items-center justify-center border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-[14px] text-[var(--tx)] hover:-translate-y-0.5 transition-all cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-[var(--tx)] ${loading ? 'animate-spin' : ''}`} />
          </button>

          {/* API Key Gateway Button */}
          <button
            onClick={() => onSelectView('auth')}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-full border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-[14px] text-xs font-medium hover:-translate-y-0.5 transition-all cursor-pointer ${
              isAuthenticated ? 'text-[var(--sig)]' : 'text-[var(--amb)]'
            }`}
            title={isAuthenticated ? 'Security Gateway: Authorized' : 'Security Gateway: Key Required'}
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span className="hidden xl:inline">{isAuthenticated ? 'Authorized' : 'Key'}</span>
          </button>

          {/* Theme Switcher Button */}
          <button
            onClick={toggleTheme}
            aria-label="Switch light or dark theme"
            className="w-9 h-9 rounded-full flex items-center justify-center border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-[14px] text-[var(--tx)] hover:-translate-y-0.5 transition-all cursor-pointer"
          >
            {theme === 'dark' ? (
              <Sun className="w-4 h-4 text-[var(--tx)]" />
            ) : (
              <Moon className="w-4 h-4 text-[var(--tx)]" />
            )}
          </button>

          {/* Mobile Menu Button */}
          <button
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Open navigation menu"
            className="min-[1120px]:hidden w-9 h-9 rounded-full flex items-center justify-center border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)]"
          >
            <Menu className="w-4 h-4" />
          </button>
        </div>
      </header>

      {/* Bottom sheet navigation (below 1120px) */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex flex-col justify-end min-[1120px]:hidden">
          <div
            className="fixed inset-0 bg-black/50 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <div className="relative z-10 p-6 bg-[var(--gl)] backdrop-blur-2xl border-t border-[var(--ln)] rounded-t-[28px] space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[var(--ln)]">
              <span className="font-medium text-base text-[var(--tx)] sora">Navigation</span>
              <button
                onClick={() => setMobileMenuOpen(false)}
                className="w-8 h-8 rounded-full flex items-center justify-center border border-[var(--ln)] text-[var(--mu)]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {[...navItems, ...secondaryNavItems].map((item) => (
                <button
                  key={item.id}
                  onClick={() => {
                    onSelectView(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`px-4 py-3 rounded-2xl text-left text-sm font-medium border border-[var(--ln)] transition-colors ${
                    currentView === item.id
                      ? 'bg-[var(--tx)] text-[var(--bg)]'
                      : 'bg-[var(--gl)] text-[var(--tx)]'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </>
  );
};
