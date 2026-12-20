import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'HMAC Payload Signing Playground',
  description:
    'Learn how to hash request payloads with HMAC — Next.js frontend + Express backend, no database.',
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
