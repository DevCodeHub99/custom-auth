import type { MetadataRoute } from 'next';

const appUrl = (process.env.NEXT_PUBLIC_APP_URL ?? 'http://localhost:3000').replace(
  /\/+$/,
  ''
);

export default function robots(): MetadataRoute.Robots {
  const disallowed = ['/api/auth/', '/dashboard', '/profile'];

  return {
    rules: [
      {
        userAgent: '*',
        allow: '/',
        disallow: disallowed,
      },
      {
        userAgent: ['Googlebot', 'GPTBot', 'ClaudeBot', 'Google-Extended'],
        allow: '/',
        disallow: disallowed,
      },
    ],
    sitemap: `${appUrl}/sitemap.xml`,
  };
}
