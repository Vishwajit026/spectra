/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        border: "hsl(var(--border))",
        ring: "hsl(var(--ring))",
        threat: {
          critical: "hsl(var(--threat-critical))",
          high: "hsl(var(--threat-high))",
          medium: "hsl(var(--threat-medium))",
          low: "hsl(var(--threat-low))",
          info: "hsl(var(--threat-info))",
        },
      },
    },
  },
  plugins: [],
};
