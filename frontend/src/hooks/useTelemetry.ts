import { useContext } from 'react';
import { TelemetryContext, type TelemetryContextType } from '../context/telemetryContextDef';

export const useTelemetry = (): TelemetryContextType => {
  const context = useContext(TelemetryContext);
  if (!context) {
    throw new Error('useTelemetry must be used within a TelemetryProvider');
  }
  return context;
};
