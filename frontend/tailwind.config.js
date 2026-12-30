/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#060D0B',
        emeraldSurface: '#0B1A15',
        emeraldCard: '#0F221B',
        gold: '#C8A96A',
        goldBright: '#DFC48D',
        ivory: '#F5F2EB',
        sage: '#8FA39B',
        crimson: '#D94B4B',
      },
      fontFamily: {
        serif: ['"Cormorant Garamond"', 'Georgia', 'serif'],
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
    },
  },
  plugins: [],
};
