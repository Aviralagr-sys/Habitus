import React from 'react';
import { ErrorState } from '../common/ErrorState';

/** A bug in one security tab must not blank the whole dashboard, and must not look like "all clear". */
export class SectionBoundary extends React.Component<{ name: string; children: React.ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  componentDidCatch(error: Error): void {
    console.error(`Security tab "${this.props.name}" failed to render:`, error);
  }

  render(): React.ReactNode {
    if (!this.state.failed) return this.props.children;
    return <ErrorState title="This tab could not be shown" message="Something in the data was not in the expected shape, so nothing is displayed here. This does not mean everything is fine. Reload the page, and report it if it keeps happening." onRetry={() => this.setState({ failed: false })} />;
  }
}
