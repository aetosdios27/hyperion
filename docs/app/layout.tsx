import { RootProvider } from 'fumadocs-ui/provider/next';
import type { Metadata, Viewport } from 'next';
import localFont from 'next/font/local';
import type { ReactNode } from 'react';
import { siteUrl } from '@/lib/shared';
import './global.css';

const geistSans = localFont({
  src: './fonts/Geist-Variable.woff2',
  variable: '--font-geist-sans',
  weight: '100 900',
  display: 'swap',
});

const geistMono = localFont({
  src: './fonts/GeistMono-Variable.woff2',
  variable: '--font-geist-mono',
  weight: '100 900',
  display: 'swap',
});

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: {
    template: '%s · Hyperion Docs (runhyperion.dev)',
    default: 'Hyperion Docs — Local Rust Wire Firewall & Secret Isolation Runtime',
  },
  description:
    'Documentation for Hyperion (runhyperion.dev, CLI: hyp): single-binary local Rust wire firewall, Ghost Credentials, Freeze-and-Escalate approvals, Postgres/Redis/AWS/SSH protocol guards, and --strict kernel sandboxing.',
  openGraph: { siteName: 'Hyperion Docs (runhyperion.dev)', type: 'website' },
  twitter: { card: 'summary' },
};

const entityJsonLd = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  '@id': 'https://runhyperion.dev/#software',
  name: 'Hyperion',
  alternateName: ['hyp', 'Hyperion CLI', 'runhyperion.dev'],
  url: 'https://runhyperion.dev/',
  softwareVersion: '0.4.0',
  applicationCategory: 'DeveloperApplication, SecurityApplication',
  operatingSystem: 'Linux, macOS, Windows',
  license: 'https://www.apache.org/licenses/LICENSE-2.0',
  codeRepository: 'https://github.com/aetosdios27/hyperion',
  sameAs: [
    'https://runhyperion.dev/',
    'https://docs.runhyperion.dev/',
    'https://github.com/aetosdios27/hyperion',
  ],
};

export const viewport: Viewport = {
  themeColor: '#000000',
  colorScheme: 'dark light',
};

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable}`} suppressHydrationWarning>
      <head>
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(entityJsonLd) }}
        />
      </head>
      <body className="flex min-h-screen flex-col">
        <RootProvider theme={{ defaultTheme: 'dark' }}>{children}</RootProvider>
      </body>
    </html>
  );
}
