import { createMDX } from 'fumadocs-mdx/next';

const withMDX = createMDX();

/** @type {import('next').NextConfig} */
const config = {
  reactStrictMode: true,
  poweredByHeader: false,
  async rewrites() {
    return [
      // Raw markdown for agents: /quickstart.md → /llms.mdx/quickstart.md
      { source: '/:path*.md', destination: '/llms.mdx/:path*.md' },
    ];
  },
};

export default withMDX(config);
