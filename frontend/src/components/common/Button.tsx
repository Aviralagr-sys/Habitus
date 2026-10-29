import React from 'react';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'default' | 'main' | 'round';
  size?: 'sm' | 'md' | 'lg';
  children?: React.ReactNode;
}

export const Button: React.FC<ButtonProps> = ({
  variant = 'default',
  size = 'md',
  className = '',
  children,
  style,
  ...props
}) => {
  let baseClass =
    'inline-flex items-center gap-2 rounded-full font-medium transition-all duration-200 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed select-none';

  let customStyle: React.CSSProperties = { ...style };

  if (variant === 'main') {
    baseClass +=
      ' border border-transparent shadow-sm hover:opacity-90 hover:-translate-y-0.5 active:translate-y-0';
    customStyle = {
      backgroundColor: 'var(--tx)',
      color: 'var(--bg)',
      ...customStyle,
    };
  } else if (variant === 'round') {
    baseClass +=
      ' w-10 h-10 p-0 justify-center border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-[14px] text-[var(--tx)] hover:-translate-y-0.5 hover:border-[var(--tx)]';
  } else {
    baseClass +=
      ' border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-[14px] text-[var(--tx)] hover:-translate-y-0.5 hover:border-[var(--tx)]';
  }

  if (variant !== 'round') {
    if (size === 'sm') baseClass += ' px-3.5 py-1.5 text-xs';
    else if (size === 'lg') baseClass += ' px-6 py-3 text-base';
    else baseClass += ' px-5 py-2.5 text-sm';
  }

  return (
    <button className={`${baseClass} ${className}`} style={customStyle} {...props}>
      {children}
    </button>
  );
};
