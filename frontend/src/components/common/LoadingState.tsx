import React from 'react';

interface LoadingStateProps {
  message?: string;
  rows?: number;
  className?: string;
}

export const LoadingState: React.FC<LoadingStateProps> = ({
  message = 'Loading telemetry data...',
  rows = 3,
  className = '',
}) => {
  return (
    <div
      role="status"
      aria-live="polite"
      className={`flex flex-col items-center justify-center p-12 space-y-5 rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md ${className}`}
    >
      <div className="relative flex items-center justify-center">
        <div className="w-9 h-9 rounded-full border-2 border-[var(--ln)] border-t-[var(--sig)] animate-spin" />
        <div className="absolute w-5 h-5 rounded-full border-2 border-[var(--ln)] border-b-[var(--vio)] animate-spin [animation-direction:reverse]" />
      </div>

      <p className="text-sm font-normal text-[var(--mu)] text-center max-w-md">
        {message}
      </p>

      {rows > 0 && (
        <div className="w-full max-w-md space-y-2.5 pt-2">
          {Array.from({ length: rows }).map((_, idx) => (
            <div
              key={idx}
              className="h-3 bg-[var(--ln)] rounded-full animate-pulse"
              style={{ width: `${80 - idx * 18}%`, opacity: 0.8 - idx * 0.2 }}
            />
          ))}
        </div>
      )}
    </div>
  );
};
