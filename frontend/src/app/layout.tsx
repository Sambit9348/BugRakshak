import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "BugRakshak | AI Cybersecurity Threat Detection",
  description: "Log ingestion, threat detection, live alerts, and AI incident explanations",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
