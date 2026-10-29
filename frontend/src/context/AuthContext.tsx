import React, { useEffect, useState, type ReactNode } from 'react';
import { SESSION_KEY, accountApi } from '../services/api';
import { AuthContext } from './authContextDef';

const SESSION_STORAGE_KEY = 'telemetry_session_api_key';

export const AuthProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [apiKey, setApiKeyState] = useState<string>(() => {
    try {
      return sessionStorage.getItem(SESSION_STORAGE_KEY) || '';
    } catch {
      return '';
    }
  });

  const [isAuthModalOpen, setIsAuthModalOpen] = useState<boolean>(false); // opened below once we know no cookie session exists (avoids a login flash on reload)

  const setApiKey = (key: string) => {
    const trimmed = key.trim();
    setApiKeyState(trimmed);
    try {
      if (trimmed && trimmed !== SESSION_KEY) {
        sessionStorage.setItem(SESSION_STORAGE_KEY, trimmed);
      } else {
        sessionStorage.removeItem(SESSION_STORAGE_KEY);
      }
    } catch {
      // ignore storage errors
    }
    if (trimmed) {
      setIsAuthModalOpen(false);
    }
  };

  // A cookie session survives reloads on its own; ask the server instead of keeping anything in storage.
  useEffect(() => {
    if (apiKey) return;
    accountApi.me().then(() => setApiKeyState(SESSION_KEY)).catch(() => setIsAuthModalOpen(true));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const clearApiKey = () => {
    if (apiKey === SESSION_KEY) accountApi.logout().catch(() => undefined);
    setApiKeyState('');
    try {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {
      // ignore
    }
    setIsAuthModalOpen(true);
  };

  return (
    <AuthContext.Provider
      value={{
        apiKey,
        setApiKey,
        clearApiKey,
        isAuthenticated: Boolean(apiKey),
        isAuthModalOpen,
        openAuthModal: () => setIsAuthModalOpen(true),
        closeAuthModal: () => setIsAuthModalOpen(false),
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};
