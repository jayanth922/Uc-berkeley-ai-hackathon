import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Gauntlet — AI Red-Team",
  description: "Adaptive adversarial testing for LLM chatbots",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#09090b] text-zinc-100 antialiased">
        <div className="relative z-10">{children}</div>
      </body>
    </html>
  );
}
