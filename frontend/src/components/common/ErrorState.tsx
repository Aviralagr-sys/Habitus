import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';
import { Button } from './Button';

interface ErrorStateProps {
  title?: string;
  message: string;
  onRetry?: () => void;
  className?: string;
}

export const ErrorState: React.FC<ErrorStateProps> = ({
  title = 'Connection problem',
  message,
  onRetry,
  className = '',
}) => {
  return (
    <div
      role="alert"
      className={`flex flex-col items-center justify-center p-10 text-center rounded-[20px] border border-[var(--rest)]/30 bg-[var(--gl)] backdrop-blur-md ${className}`}
    >
      <div className="w-12 h-12 mb-4 flex items-center justify-center text-[var(--rest)] bg-[var(--rest)]/10 rounded-full border border-[var(--rest)]/30">
        <AlertCircle className="w-5 h-5" />
      </div>

      <h4 className="text-lg font-normal text-[var(--tx)] sora">{title}</h4>
      <p className="max-w-md mt-1.5 text-sm text-[var(--mu)] leading-relaxed">{message}</p>

      {onRetry && (
        <div className="mt-5">
          <Button onClick={onRetry} size="sm">
            <RefreshCw className="w-3.5 h-3.5" />
            Try again
          </Button>
        </div>
      )}
    </div>
  );
};
