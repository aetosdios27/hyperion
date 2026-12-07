import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';
import { Wordmark } from '@/components/mark';
import { githubUrl, version, websiteUrl } from './shared';

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: <Wordmark />,
      url: '/',
    },
    githubUrl,
    links: [
      { text: 'Website', url: websiteUrl, external: true },
      { type: 'button', text: `Install ${version}`, url: `${websiteUrl}/#install`, external: true },
    ],
  };
}
