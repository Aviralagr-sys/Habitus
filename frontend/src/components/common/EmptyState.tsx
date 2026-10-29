import React from 'react';
import { Database, Inbox } from 'lucide-react';

interface EmptyStateProps {
  title?: string;
  message?: string;
  icon?: 'database' | 'inbox';
  action?: React.ReactNode;
  className?: string;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  title = 'No telemetry recorded',
  message = 'Connect a host agent or pick a different time range to begin viewing observations.',
  icon = 'database',
  action,
  className = '',
}) => {
  return (
    <div
      className={`flex flex-col items-center justify-center p-12 text-center rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md ${className}`}
    >
      <div className="w-12 h-12 mb-4 flex items-center justify-center text-[var(--mu)] bg-[var(--gl)] rounded-full border border-[var(--ln)]">
        {icon === 'database' ? (
          <Database className="w-5 h-5 text-[var(--mu)]" />
        ) : (
          <Inbox className="w-5 h-5 text-[var(--mu)]" />
        )}
      </div>

      <h4 className="text-lg font-normal text-[var(--tx)] sora">{title}</h4>
      <p className="max-w-md mt-1.5 text-sm text-[var(--mu)] leading-relaxed">{message}</p>

      {action && <div className="mt-5">{action}</div>}
    </div>
  );
};
