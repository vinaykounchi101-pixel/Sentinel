import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        slatebg: "#0b1120",
        surface: "#111827",
        bordercol: "#1f2937",
      },
    },
  },
  plugins: [],
};

export default config;
