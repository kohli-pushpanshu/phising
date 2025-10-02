import '../styles/globals.css';

export const metadata = {
  title: 'PhishShield',
  description: 'Demo prototype for SIH'
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
