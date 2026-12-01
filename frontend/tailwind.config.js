/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#050914',
          surface: '#0B1222',
          elevated: '#111B33',
          border: '#1E2D4A',
          cyan: '#06B6D4',
          blue: '#2563EB',
        },
      },
      boxShadow: {
        glow: '0 0 24px -6px rgba(6, 182, 212, 0.25)',
      },
    },
  },
  plugins: [],
}
